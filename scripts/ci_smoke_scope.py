#!/usr/bin/env python3
"""Classify changed paths for the pull-request checks.

``pr_scope`` decides which pull-request jobs run at all:

* ``docs``: only prose (``docs/**`` outside ``docs/generated/``, and top-level ``*.md`` the
  installer does not ship: README.md and AGENTS.md are in install/MANIFEST.sha256). The
  static gates (documentation policy, generated files, repository hygiene) and every test that
  reads documentation run; the Python shards, PostgreSQL suite, smoke shards and the acceptance
  jobs are skipped.
* ``workflows``: ``.github`` metadata and workflows, optionally with docs. Adds actionlint and the
  workflow contract tests to the docs set.
* ``code``: anything else, alone or mixed with the above. Every check runs, as before.

A file the installer ships (install/MANIFEST.sha256) or an image build copies (every COPY/ADD
source in the repository's Dockerfiles) is code even when it is Markdown: ``python_mode`` is
``full`` for it, so the static gates (install manifest, documentation policy) run, and an image
source outside ui/ also selects the backend image and smoke checks.

A workflow that defines a scoped job is code: changing it must exercise the jobs it defines.
The finer ``python_mode``/``e2e_area``/stack outputs still select work inside a code run.

``dast`` and ``browser`` decide whether a pull request runs the two slowest smoke shards
(``smoke_shards``). Each is true unless every changed runtime path is one that shard provably does
not exercise; anything not listed as independent of the shard selects it. Pushes to main and the
release candidate always run both (``--all``).
"""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict, deque
import fnmatch
import json
import shlex
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path


BACKEND_ROOTS = ("api/", "scanner/", "db/", "tests/e2e/")
BACKEND_FILES = frozenset({
    "docker-compose.yml",
    "Makefile",
    "scanner.sh",
    "scripts/generate_public_api_contract.py",
    "scripts/ci_smoke_scope.py",
    "scripts/wait_for_running_prebuild.py",
    "docs/generated/public-openapi-manifest.json",
    "ui/src/lib/publicApi.generated.ts",
    "ui/src/lib/scanContract.generated.ts",
    "ui/src/lib/huntContract.generated.ts",
    "tests/test_public_api_contract_generation.py",
    ".github/workflows/e2e-pr.yml",
    ".github/workflows/e2e.yml",
    ".github/smoke-image-cache.hcl",
    "scripts/merge_e2e_scorecards.py",
})
UI_CONTRACT_FILES = frozenset({
    "api/api.py",
    "api/scan/contracts.py",
    "api/public_api_contract.py",
    "scripts/generate_scan_contract.py",
    "scripts/generate_hunt_contract.py",
    "scripts/generate_public_api_contract.py",
    "docs/generated/public-openapi-manifest.json",
    ".github/workflows/e2e-pr.yml",
    ".github/workflows/v2-contracts.yml",
})
# These change the production UI image or its dependencies, so keep the image gate.
UI_IMAGE_FILES = frozenset({
    "ui/Dockerfile",
    "ui/package.json",
    "ui/package-lock.json",
    "ui/next.config.js",
})
UI_SOURCE_ROOTS = ("ui/src/", "ui/public/", "ui/tests/browser/", "ui/test-manifests/")
PYTHON_SKIP_FILES = frozenset({"LICENSE", ".gitignore"})
PYTHON_FULL_METADATA = frozenset({"RELEASES.md", "install/STABLE_VERSION"})

# Workflows whose pull-request jobs are scoped by ``pr_scope``, plus the inputs those jobs share.
# Editing one of them is a code change, so the edit runs every job it defines.
SCOPED_CI_FILES = frozenset({
    ".github/workflows/python-suite.yml",
    ".github/workflows/e2e-pr.yml",
    ".github/workflows/hunt-ssh-acceptance.yml",
    ".github/workflows/data-lifecycle.yml",
    ".github/workflows/commit-policy.yml",
})
# Only these parts of .github are workflow metadata. Composite actions, the CodeQL config, the
# smoke image cache and the requirement locks change what jobs execute, so they are code.
WORKFLOW_ROOTS = (".github/workflows/", ".github/ISSUE_TEMPLATE/", ".github/rulesets/")
WORKFLOW_FILES = frozenset({
    ".github/CODEOWNERS", ".github/PULL_REQUEST_TEMPLATE.md", ".github/dependabot.yml",
})
# Tests that guard documentation or this classification always run in a docs or workflows scope.
SCOPED_ALWAYS_TESTS = (
    "tests/test_ci_smoke_scope.py",
    "tests/test_documentation_policy.py",
    "tests/test_public_repo_hygiene.py",
    "tests/test_v2_documentation_contract.py",
)
PR_SCOPES = ("docs", "workflows", "code")


def _installed_files(repo_root: Path) -> frozenset[str]:
    """Files the installer ships (install/MANIFEST.sha256): README.md and AGENTS.md among them."""
    manifest = repo_root / "install" / "MANIFEST.sha256"
    if not manifest.is_file():
        return frozenset()
    return frozenset(
        line.split(maxsplit=1)[1].strip()
        for line in manifest.read_text(encoding="utf-8").splitlines()
        if len(line.split(maxsplit=1)) == 2
    )


INSTALLED_FILES = _installed_files(Path(__file__).resolve().parents[1])


# Image build contexts: every Dockerfile builds from the repository root except the UI's.
DOCKERFILE_CONTEXTS = {"ui/Dockerfile": "ui"}


def _dockerfiles(repo_root: Path) -> list[Path]:
    return sorted(
        path for pattern in ("**/Dockerfile", "**/Dockerfile.*", "**/*.Dockerfile")
        for path in repo_root.glob(pattern)
        if path.is_file() and "node_modules" not in path.parts
    )


def image_copy_sources(repo_root: Path) -> frozenset[str]:
    """Build-context sources (files, directories or globs) every Dockerfile COPYs or ADDs.

    Sources are repository-relative. ``COPY --from`` copies from another stage, not from the
    repository, and is ignored. A context root (``COPY . .``) is the context directory itself.
    """
    sources: set[str] = set()
    for dockerfile in _dockerfiles(repo_root):
        relative = dockerfile.relative_to(repo_root).as_posix()
        context = DOCKERFILE_CONTEXTS.get(relative, "")
        for line in dockerfile.read_text(encoding="utf-8").splitlines():
            words = line.strip().split(None, 1)
            if len(words) != 2 or words[0].upper() not in {"COPY", "ADD"}:
                continue
            tokens = shlex.split(words[1])
            if any(token.startswith("--from") for token in tokens):
                continue
            arguments = [token for token in tokens if not token.startswith("--")]
            for source in arguments[:-1]:
                source = source.strip("/").removeprefix("./")
                if source in {"", "."}:
                    source = context
                elif context:
                    source = f"{context}/{source}"
                sources.add(source or ".")
    return frozenset(sources)


IMAGE_COPY_SOURCES = image_copy_sources(Path(__file__).resolve().parents[1])


def copied_into_image(path: str) -> bool:
    """True when an image build copies ``path`` from the build context."""
    for source in IMAGE_COPY_SOURCES:
        if source == "." or path == source or path.startswith(f"{source}/"):
            return True
        if any(char in source for char in "*?[") and fnmatch.fnmatchcase(path, source):
            return True
    return False


def shipped(path: str) -> bool:
    """The installer or an image build ships ``path``: a change to it is never only prose."""
    return path in INSTALLED_FILES or copied_into_image(path)


def isolated_e2e_area(path: str) -> str | None:
    """Return one area only for paths with an unambiguous product owner."""
    if (
        path.startswith(("api/ai_gate/", "api/ai_gate_"))
        or path == "api/worker_handlers/ai_gate.py"
    ):
        return "ai_gate"
    if path.startswith("api/hunt/") or path == "tests/e2e/hunt_authz_proof.py":
        return "hunt"
    return None


def e2e_area(paths: Iterable[str]) -> str:
    changed = set(paths)
    runtime = {
        path for path in changed
        if not (
            (path.startswith("docs/") or path.startswith("ui/"))
            and path not in BACKEND_FILES
        )
        and not (path.startswith("tests/") and not path.startswith("tests/e2e/"))
    }
    areas = {isolated_e2e_area(path) for path in runtime}
    return next(iter(areas)) if len(areas) == 1 and None not in areas else "all"


def python_mode(paths: Iterable[str]) -> str:
    changed = set(paths)
    relevant = {
        path for path in changed
        if path in PYTHON_FULL_METADATA or path.startswith("docs/releases/") or shipped(path)
        or not (
            path.startswith("docs/") or path.endswith(".md")
            or path.startswith(".github/rulesets/") or path in PYTHON_SKIP_FILES
        )
    }
    if not relevant:
        return "skip"
    if all(path.startswith(UI_SOURCE_ROOTS) and path not in BACKEND_FILES for path in relevant):
        return "ui"
    return "full"


def _backend_path(path: str) -> bool:
    return (
        path in BACKEND_FILES or path.startswith(BACKEND_ROOTS)
        or (copied_into_image(path) and not path.startswith("ui/"))
    )


# Acceptance runners the DAST and browser shards never execute: each drives another workflow or
# E2E area. tests/e2e/run_e2e.py, harness.py and the fixtures are shared and stay relevant.
OTHER_ACCEPTANCE_RUNNERS = frozenset({
    "tests/e2e/hunt_authz_proof.py",
    "tests/e2e/run_device_physical_acceptance.py",
    "tests/e2e/run_external_wire_acceptance.py",
    "tests/e2e/run_hunt_ssh_acceptance.py",
})
# Worker-side scanner payloads the real-stack browser acceptance never reaches: it drives the UI
# against the API, and the one Scan it starts is cancelled before a tool runs. A change here that
# broke the API's startup still fails the `core` shard, which starts the same stack.
BROWSER_INDEPENDENT_ROOTS = (
    "scanner/scanner_tools/",
    "scanner/payloads/",
    "scanner/wordlists/",
)
BROWSER_INDEPENDENT_FILES = frozenset({
    "scripts/merge_e2e_scorecards.py",
    *OTHER_ACCEPTANCE_RUNNERS,
})


def dast_shard_needed(paths: Iterable[str]) -> bool:
    """The DAST E2E area can be affected: a backend path outside the isolated Hunt, Model Intake
    and AI Gate areas and the other areas' acceptance runners changed."""
    return any(
        _backend_path(path)
        and isolated_e2e_area(path) is None
        and path not in OTHER_ACCEPTANCE_RUNNERS
        for path in paths
    )


def browser_shard_needed(paths: Iterable[str]) -> bool:
    """The real-stack browser acceptance can be affected: the UI, a UI contract or image file, or
    any backend path other than the worker-side scanner payloads and other acceptance runners."""
    return any(
        path.startswith("ui/") or path in UI_CONTRACT_FILES or path in UI_IMAGE_FILES
        or (
            _backend_path(path)
            and not path.startswith(BROWSER_INDEPENDENT_ROOTS)
            and path not in BROWSER_INDEPENDENT_FILES
        )
        for path in paths
    )


def smoke_shards(paths: Iterable[str]) -> dict[str, bool]:
    changed = set(paths)
    return {"dast": dast_shard_needed(changed), "browser": browser_shard_needed(changed)}


# The smoke shards (e2e-pr.yml). `ui` is the UI contracts and production build, which need no stack.
SMOKE_SHARDS = ("dast", "core", "browser", "ui")


def active_smoke_shards(
    event: str, selection: dict[str, object], *, full_ci: bool = False,
) -> list[str]:
    """The smoke shards that have work for this event and selection; only these start a runner.

    On a push to main (or a pull request opted into ``full_ci``), every selected Docker E2E shard
    runs. On a regular pull request or merge queue, Docker stack builds are skipped and only fast
    UI checks run when UI files or UI contracts changed.
    """
    run_full_e2e = event == "push" or (full_ci and event != "merge_group")
    backend, ui, stack = (selection[key] is True for key in ("backend", "ui", "stack"))
    area = selection["e2e_area"]
    active = []
    if run_full_e2e:
        if backend and area in {"all", "dast"} and selection["dast"] is True:
            active.append("dast")
        if backend and area != "dast":
            active.append("core")
        if (stack and selection["browser"] is True) or (ui and not stack):
            active.append("browser")
        if ui and stack:
            active.append("ui")
        return active
    ui_direct = selection.get("ui_direct")
    ui_contract = selection.get("ui_contract")
    if ui_direct is None and ui_contract is None:
        # Backwards-compatible fallback for callers passing only backend/ui/stack.
        if ui and (event == "merge_group" or not stack):
            active.append("browser")
        return active
    if ui_direct is True:
        active.append("browser")
    elif ui_contract is True:
        active.append("ui")
    return active


def ui_pr_scope(paths: Iterable[str]) -> dict[str, bool]:
    changed = set(paths)
    return {
        "ui_direct": any(path.startswith("ui/") for path in changed),
        "ui_contract": any(path in UI_CONTRACT_FILES for path in changed),
    }


def classify_paths(paths: Iterable[str]) -> dict[str, bool]:
    changed = set(paths)
    backend = any(_backend_path(path) for path in changed)
    ui = backend or any(
        path.startswith("ui/") or path in UI_CONTRACT_FILES
        for path in changed
    )
    stack = backend or bool(changed & (UI_IMAGE_FILES | UI_CONTRACT_FILES))
    return {"backend": backend, "ui": ui, "stack": stack}


def path_kind(path: str) -> str:
    """Return ``docs``, ``workflows`` or ``code`` for one changed path."""
    if (
        path in BACKEND_FILES or path in UI_CONTRACT_FILES or path in SCOPED_CI_FILES
        or shipped(path)
    ):
        return "code"
    if path.startswith(".github/"):
        return "workflows" if path.startswith(WORKFLOW_ROOTS) or path in WORKFLOW_FILES else "code"
    if path.startswith("docs/generated/"):
        return "code"
    if path.startswith("docs/") or ("/" not in path and path.endswith(".md")):
        return "docs"
    return "code"


def pr_scope(paths: Iterable[str]) -> str:
    """The widest kind among the changed paths; an empty or unknown diff is code."""
    kinds = {path_kind(path) for path in paths}
    if not kinds or "code" in kinds:
        return "code"
    return "workflows" if "workflows" in kinds else "docs"


def _read_tokens(paths: Iterable[str]) -> set[str]:
    tokens: set[str] = set()
    for path in paths:
        name = Path(path).name
        tokens.update({path, name})
        if path.endswith(".md"):
            tokens.add(".md")
        if "/" not in path:
            tokens.add(Path(path).stem)
        if path.startswith("docs/"):
            tokens.add("docs")
        if path.startswith(".github/"):
            tokens.update({".github", "workflows"})
    return {token for token in tokens if token}


def scoped_test_files(paths: Iterable[str], repo_root: Path) -> list[str]:
    """Every test that can read a changed docs or workflow file, for a non-code scope.

    A test is selected when its source names a changed path, its file name, a top-level file's
    stem (``README``, ``RELEASES``), the directory it lives in (``docs``, ``.github``,
    ``workflows``) or ``.md`` for any Markdown change. Selection errs towards running more.
    """
    tokens = _read_tokens(paths)
    selected = set(SCOPED_ALWAYS_TESTS)
    for test in sorted((repo_root / "tests").rglob("test_*.py")):
        source = test.read_text(encoding="utf-8", errors="replace")
        if any(token in source for token in tokens):
            selected.add(test.relative_to(repo_root).as_posix())
    return sorted(path for path in selected if (repo_root / path).is_file())


# Fast core invariant tests that always run on impacted code PRs (~5s total).
IMPACTED_CORE_TESTS = (
    "tests/test_ci_smoke_scope.py",
    "tests/test_install_manifest.py",
    "tests/test_undefined_names_gate.py",
)
# Generic file stems that would match too many unrelated test files if searched bare.
_GENERIC_STEMS = frozenset({
    "__init__", "api", "app", "base", "cli", "client", "common", "config", "constants",
    "contracts", "core", "db", "errors", "helpers", "http", "index", "init", "jobs",
    "main", "models", "policy", "probe", "router", "runner", "scan", "schema", "schemas",
    "service", "settings", "state", "store", "test", "types", "utils", "worker",
})
# Cap direct impacted selection on huge cross-cutting diffs so a single PR runner stays fast;
# full 11-shard certification still runs on push to main and on PRs labeled `full-ci`.
MAX_IMPACTED_UNIT_FILES = 60
MAX_IMPACTED_POSTGRES_FILES = 15


def _impact_tokens(paths: Iterable[str]) -> set[str]:
    """Source tokens that identify tests covering the changed code files."""
    tokens: set[str] = set()
    for raw in paths:
        path = raw.strip()
        if not path or path.startswith("tests/test_"):
            continue
        p = Path(path)
        name = p.name
        stem = p.stem
        # Non-test helper under tests/ (e.g. tests/disposable_postgres.py): match its stem.
        if path.startswith("tests/") and p.suffix == ".py" and stem not in _GENERIC_STEMS:
            tokens.add(stem)
            continue
        # Workflow / script / config paths: match full path or filename.
        if path.startswith((".github/", "docs/", "install/", "security/")):
            tokens.update({path, name})
            continue
        if p.suffix == ".py":
            parts = list(p.with_suffix("").parts)
            # Qualified dotted module names (e.g. api.runtime.target_backoff, runtime.target_backoff).
            if len(parts) >= 2:
                tokens.add(".".join(parts))
                if parts[0] in {"api", "scanner"} and len(parts) >= 2:
                    tokens.add(".".join(parts[1:]))
            if len(parts) >= 3:
                tokens.add(".".join(parts[-2:]))
            if stem not in _GENERIC_STEMS and len(stem) >= 4:
                tokens.add(stem)
            elif len(parts) >= 2:
                tokens.add(f"{parts[-2]}/{name}")
        else:
            tokens.add(path)
            if name not in {"Dockerfile", "Makefile", "package.json", "package-lock.json", "README.md"}:
                tokens.add(name)
    return {token for token in tokens if token}


def _import_dependents(repo_root: Path, changed: set[str]) -> dict[str, int]:
    """Find local Python files that import a changed file, directly or through helpers."""
    changed = {
        name for name in changed if Path(name).parts[0] in {"api", "scanner", "scripts", "client", "tests"}
        and not Path(name).name.startswith("test_")
    }
    if not changed:
        return {}
    paths = [
        path.relative_to(repo_root).as_posix()
        for directory in ("api", "scanner", "scripts", "client", "tests")
        for path in (repo_root / directory).rglob("*.py")
    ]
    modules: dict[str, set[str]] = defaultdict(set)
    for name in set(paths) | changed:
        parts = Path(name).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        modules[".".join(parts)].add(name)
        if len(parts) > 1 and parts[0] in {"api", "scanner", "scripts", "tests"}:
            modules[".".join(parts[1:])].add(name)
        if parts[:2] == ("client", "src"):
            modules[".".join(parts[2:])].add(name)

    dependents: dict[str, set[str]] = defaultdict(set)
    for name in paths:
        package = Path(name).parent.parts
        source = (repo_root / name).read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=name)
        except SyntaxError:
            continue  # the syntax check and textual matcher still see this file
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level > len(package):
                    continue
                prefix = package[:len(package) - node.level + 1] if node.level else ()
                module = ".".join(p for p in (*prefix, node.module) if p)
                imports = [module, *(f"{module}.{alias.name}".lstrip(".") for alias in node.names)]
            else:
                continue
            for module in imports:
                parts = module.split(".")
                for index in range(1, len(parts) + 1):
                    for dependency in modules.get(".".join(parts[:index]), ()):
                        dependents[dependency].add(name)

    distance = dict.fromkeys(changed, 0)
    pending = deque(changed)
    while pending:
        current = pending.popleft()
        for item in dependents[current]:
            if item not in distance:
                distance[item] = distance[current] + 1
                pending.append(item)
    return distance


def impacted_python_tests(paths: Iterable[str], repo_root: Path) -> dict[str, list[str]]:
    """Select the Python unit and PostgreSQL test files impacted by ``paths`` for fast PR runs.

    Includes directly changed test files, fast core invariants, and every test file referencing a
    changed module, path, or helper. Splits results into ``unit`` (non-DB) and ``postgres`` (DB)
    using ``scripts/run_postgres_suite.py`` discovery.
    """
    import importlib.util

    pg_spec = importlib.util.spec_from_file_location(
        "run_postgres_suite", repo_root / "scripts" / "run_postgres_suite.py",
    )
    assert pg_spec and pg_spec.loader
    pg_mod = importlib.util.module_from_spec(pg_spec)
    pg_spec.loader.exec_module(pg_mod)
    db_files = {
        path.relative_to(repo_root).as_posix()
        for path in pg_mod.discover(repo_root)
    }

    changed = list(paths)
    direct = {
        path for path in changed
        if path.startswith("tests/") and Path(path).name.startswith("test_") and path.endswith(".py")
        and (repo_root / path).is_file()
    }
    core = {path for path in IMPACTED_CORE_TESTS if (repo_root / path).is_file()}
    tokens = _impact_tokens(changed)

    imported = _import_dependents(repo_root, {path for path in changed if path.endswith(".py")})
    matched = {
        path for path in imported
        if path.startswith("tests/") and Path(path).name.startswith("test_") and (repo_root / path).is_file()
    } - direct - core
    literal_matches = set()
    if tokens:
        for test in sorted((repo_root / "tests").rglob("test_*.py")):
            rel = test.relative_to(repo_root).as_posix()
            if rel in direct or rel in core:
                continue
            source = test.read_text(encoding="utf-8", errors="replace")
            if any(token in source for token in tokens):
                matched.add(rel)
                literal_matches.add(rel)

    # Always keep direct + core tests; fill remaining budget with matched tests (shortest/fastest
    # recorded durations first when available so PRs stay under the ~3-4 min budget).
    durations_path = repo_root / "scripts" / "python_suite_durations.json"
    recorded = json.loads(durations_path.read_text(encoding="utf-8")) if durations_path.is_file() else {}
    py_dur = recorded.get("python", {})
    pg_dur = recorded.get("postgres", {})

    unit_fixed = sorted((direct | core) - db_files)
    pg_fixed = sorted((direct | core) & db_files)
    def priority(name, durations, default):
        distance = imported.get(name, float("inf"))
        if name in literal_matches:
            distance = min(distance, 1)
        return distance, float(durations.get(name, default)), name

    unit_extra = sorted(matched - db_files, key=lambda name: priority(name, py_dur, 10.0))
    pg_extra = sorted(matched & db_files, key=lambda name: priority(name, pg_dur, 20.0))

    unit = sorted(set(unit_fixed) | set(unit_extra[:max(0, MAX_IMPACTED_UNIT_FILES - len(unit_fixed))]))
    postgres = sorted(set(pg_fixed) | set(pg_extra[:max(0, MAX_IMPACTED_POSTGRES_FILES - len(pg_fixed))]))
    dropped = sorted(matched - set(unit) - set(postgres))
    if dropped:
        print(f"::warning::{len(dropped)} impacted Python files exceeded the PR job caps: "
              + ", ".join(dropped[:8]), file=sys.stderr)
    return {"unit": unit, "postgres": postgres}


def changed_paths(base: str, head: str) -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head],
        check=True,
        capture_output=True,
    )
    return [path.decode() for path in result.stdout.split(b"\0") if path]


# Every output a code change that touches everything produces.
ALL_SELECTED = "".join(f"{line}\n" for line in (
    "backend=true", "ui=true", "stack=true", "ui_direct=true", "ui_contract=true",
    "dast=true", "browser=true", "python_mode=full", "e2e_area=all", "scope=code",
))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument(
        "--list-tests", action="store_true",
        help="print the JSON list of tests that read the changed docs or workflow files",
    )
    parser.add_argument(
        "--list-impacted-tests", action="store_true",
        help="print JSON {unit, postgres} test files impacted by the changed code files",
    )
    parser.add_argument(
        "--all", action="store_true",
        help="select every check (a push to main): no diff is read",
    )
    parser.add_argument(
        "--full-ci", action="store_true",
        help="force full E2E smoke shards on a pull request (e.g. PR labeled full-ci)",
    )
    parser.add_argument(
        "--event", default="pull_request",
        help="the triggering event, which decides the active smoke shards (smoke_shards=)",
    )
    args = parser.parse_args()
    if args.all:
        if args.base or args.head or args.list_tests or args.list_impacted_tests:
            parser.error("--all reads no diff; it takes no --base, --head or --list-*")
        print(ALL_SELECTED, end="")
        selection = {"backend": True, "ui": True, "stack": True, "ui_direct": True,
                     "ui_contract": True, "dast": True, "browser": True, "e2e_area": "all"}
        print(f"smoke_shards={json.dumps(active_smoke_shards(args.event, selection, full_ci=True))}")
        return
    if not args.base or not args.head:
        parser.error("--base and --head are required")
    paths = changed_paths(args.base, args.head)
    if args.list_tests:
        root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
        print(json.dumps(scoped_test_files(paths, root), indent=2))
        return
    if args.list_impacted_tests:
        root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
        print(json.dumps(impacted_python_tests(paths, root), indent=2))
        return
    selection: dict[str, object] = {**classify_paths(paths), **ui_pr_scope(paths), **smoke_shards(paths)}
    for key, enabled in selection.items():
        print(f"{key}={str(enabled).lower()}")
    print(f"python_mode={python_mode(paths)}")
    selection["e2e_area"] = e2e_area(paths)
    print(f"e2e_area={selection['e2e_area']}")
    print(f"scope={pr_scope(paths)}")
    print(f"smoke_shards={json.dumps(active_smoke_shards(args.event, selection, full_ci=args.full_ci))}")


if __name__ == "__main__":
    main()
