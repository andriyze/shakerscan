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
import fnmatch
import json
import shlex
import subprocess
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
        path.startswith(("api/model_intake/", "api/model_intake_"))
        or path.startswith("scanner/scanner_tools/model_intake")
        or path in {
            "api/worker_handlers/model_intake.py",
            "scanner/Dockerfile.model-intake",
            "tests/e2e/run_model_intake_physical_acceptance.py",
        }
    ):
        return "model_intake"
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
    "tests/e2e/run_model_intake_physical_acceptance.py",
})
# Worker-side scanner payloads the real-stack browser acceptance never reaches: it drives the UI
# against the API, and the one Scan it starts is cancelled before a tool runs. A change here that
# broke the API's startup still fails the `core` shard, which starts the same stack.
BROWSER_INDEPENDENT_ROOTS = (
    "scanner/scanner_tools/",
    "scanner/payloads/",
    "scanner/wordlists/",
    "scanner/model_intake_tools/",
)
BROWSER_INDEPENDENT_FILES = frozenset({
    "scanner/Dockerfile.model-intake",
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


def active_smoke_shards(event: str, selection: dict[str, object]) -> list[str]:
    """The smoke shards that have work for this event and selection; only these start a runner.

    The same rules as the shard job's "Select this shard's work" step and its UI steps:
    tests/test_ci_parallel_checks.py proves the two agree for every combination.
    """
    full = event != "merge_group"
    backend, ui, stack = (selection[key] is True for key in ("backend", "ui", "stack"))
    area = selection["e2e_area"]
    active = []
    if full and backend and area in {"all", "dast"} and selection["dast"] is True:
        active.append("dast")
    if full and backend and area != "dast":
        active.append("core")
    if (full and stack and selection["browser"] is True) or (
            ui and (event == "merge_group" or not stack)):
        active.append("browser")
    if ui and full and stack:
        active.append("ui")
    return active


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


def changed_paths(base: str, head: str) -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head],
        check=True,
        capture_output=True,
    )
    return [path.decode() for path in result.stdout.split(b"\0") if path]


# Every output a code change that touches everything produces.
ALL_SELECTED = "".join(f"{line}\n" for line in (
    "backend=true", "ui=true", "stack=true", "dast=true", "browser=true",
    "python_mode=full", "e2e_area=all", "scope=code",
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
        "--all", action="store_true",
        help="select every check (a push to main): no diff is read",
    )
    parser.add_argument(
        "--event", default="pull_request",
        help="the triggering event, which decides the active smoke shards (smoke_shards=)",
    )
    args = parser.parse_args()
    if args.all:
        if args.base or args.head or args.list_tests:
            parser.error("--all reads no diff; it takes no --base, --head or --list-tests")
        print(ALL_SELECTED, end="")
        selection = {"backend": True, "ui": True, "stack": True, "dast": True, "browser": True,
                     "e2e_area": "all"}
        print(f"smoke_shards={json.dumps(active_smoke_shards(args.event, selection))}")
        return
    if not args.base or not args.head:
        parser.error("--base and --head are required")
    paths = changed_paths(args.base, args.head)
    if args.list_tests:
        root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
        print(json.dumps(scoped_test_files(paths, root), indent=2))
        return
    selection: dict[str, object] = {**classify_paths(paths), **smoke_shards(paths)}
    for key, enabled in selection.items():
        print(f"{key}={str(enabled).lower()}")
    print(f"python_mode={python_mode(paths)}")
    selection["e2e_area"] = e2e_area(paths)
    print(f"e2e_area={selection['e2e_area']}")
    print(f"scope={pr_scope(paths)}")
    print(f"smoke_shards={json.dumps(active_smoke_shards(args.event, selection))}")


if __name__ == "__main__":
    main()
