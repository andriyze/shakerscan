"""The required smoke job spends integration time only when the changed paths need it."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ci_smoke_scope.py"
spec = importlib.util.spec_from_file_location("ci_smoke_scope", SCRIPT)
assert spec and spec.loader
scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scope)


def test_ui_copy_change_uses_ui_only_gate():
    assert scope.classify_paths(["ui/src/lib/labels.ts"]) == {
        "backend": False, "ui": True, "stack": False,
    }
    assert scope.python_mode(["ui/src/lib/labels.ts"]) == "ui"
    assert scope.e2e_area(["ui/src/lib/labels.ts"]) == "all"


def test_image_or_contract_change_keeps_stack_gate():
    for path in (
        "ui/Dockerfile", "ui/package-lock.json", "ui/next.config.js",
        "api/scan/contracts.py", "scripts/generate_public_api_contract.py",
        "ui/src/lib/publicApi.generated.ts",
    ):
        assert scope.classify_paths([path])["stack"], path
        assert scope.python_mode([path]) == "full", path


def test_backend_and_mixed_changes_keep_every_gate():
    for paths in (
        ["scanner/scan.py"], ["db/init.sql"],
        ["ui/src/lib/labels.ts", "api/api.py"],
        [".github/workflows/e2e-pr.yml"], ["scripts/ci_smoke_scope.py"],
        [".github/smoke-image-cache.hcl"], ["scripts/merge_e2e_scorecards.py"],
    ):
        assert scope.classify_paths(paths) == {
            "backend": True, "ui": True, "stack": True,
        }
        assert scope.python_mode(paths) == "full"


def test_isolated_backend_changes_select_one_e2e_area():
    cases = {
        "api/ai_gate/boundary/runner.py": "ai_gate",
        "api/hunt/authorization_evidence.py": "hunt",
    }
    for path, expected in cases.items():
        assert scope.classify_paths([path])["backend"]
        assert scope.e2e_area([path]) == expected
        assert scope.e2e_area([path, "ui/src/lib/labels.ts"]) == expected
    assert scope.e2e_area(["api/hunt/run_router.py", "api/scan/jobs.py"]) == "all"
    assert scope.e2e_area(["api/hunt/run_router.py", "api/ai_gate/runner.py"]) == "all"
    assert scope.e2e_area(["api/hunt/run_router.py", "ui/src/lib/publicApi.generated.ts"]) == "all"


def test_unrelated_change_skips_smoke_work():
    assert scope.classify_paths(["docs/overview.md"]) == {
        "backend": False, "ui": False, "stack": False,
    }
    assert scope.python_mode(["docs/overview.md"]) == "skip"
    assert scope.python_mode(["docs/releases/2.6.0.md"]) == "full"
    assert scope.python_mode(["RELEASES.md", "install/STABLE_VERSION"]) == "full"


def test_cli_classifies_an_actual_commit_diff(tmp_path: Path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "ci@example.test"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "CI"], check=True)
    label = tmp_path / "ui" / "src" / "lib" / "labels.ts"
    label.parent.mkdir(parents=True)
    label.write_text("old\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "base"], check=True)
    base = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    label.write_text("new\n")
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qam", "label"], check=True)
    head = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    output = subprocess.check_output(
        [sys.executable, str(SCRIPT), "--base", base, "--head", head],
        cwd=tmp_path,
        text=True,
    )
    assert output.splitlines() == [
        "backend=false", "ui=true", "stack=false", "ui_direct=true", "ui_contract=false",
        "dast=false", "browser=true", "python_mode=ui", "e2e_area=all", "scope=code",
        'smoke_shards=["browser"]',
    ]


def test_cli_counts_the_old_path_when_runtime_code_is_moved(tmp_path: Path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "ci@example.test"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "CI"], check=True)
    original = tmp_path / "api" / "api.py"
    original.parent.mkdir(parents=True)
    original.write_text("x = 1\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "base"], check=True)
    base = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    moved = tmp_path / "docs" / "api.py"
    moved.parent.mkdir()
    original.rename(moved)
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "move"], check=True)
    head = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    # Regular PR mode: api/api.py is a UI contract file, so only the fast Node-only `ui` shard runs.
    output = subprocess.check_output(
        [sys.executable, str(SCRIPT), "--base", base, "--head", head],
        cwd=tmp_path,
        text=True,
    )
    assert output.splitlines() == [
        "backend=true", "ui=true", "stack=true", "ui_direct=false", "ui_contract=true",
        "dast=true", "browser=true", "python_mode=full", "e2e_area=all", "scope=code",
        'smoke_shards=["ui"]',
    ]
    # Full CI mode (push to main or PR labeled `full-ci`): every Docker E2E shard runs.
    full_output = subprocess.check_output(
        [sys.executable, str(SCRIPT), "--base", base, "--head", head, "--full-ci"],
        cwd=tmp_path,
        text=True,
    )
    assert full_output.splitlines()[-1] == 'smoke_shards=["dast", "core", "browser", "ui"]'


# --- Pull-request scope: which jobs run at all -------------------------------------------------

WORKFLOWS = ROOT / ".github" / "workflows"
CODE_PATHS = (
    "api/api.py", "scanner/scan.py", "ui/src/lib/labels.ts", "db/init.sql", "client/pyproject.toml",
    "install/install.sh", "install/README.md", "scripts/ci_smoke_scope.py", "tests/test_x.py",
    "scanner/requirements.lock", "ui/package-lock.json", "ui/Dockerfile", "Dockerfile",
    "skills/hunt/SKILL.md", "skills/web/core/README.md", ".claude/commands/hunt.md",
    "docs/generated/public-openapi-manifest.json", "LICENSE", "VERSION",
    "README.md", "AGENTS.md",
    ".github/requirements/pytest.lock", ".github/actions/docker-hub-mirror/action.yml",
    ".github/codeql/codeql-config.yml", ".github/smoke-image-cache.hcl",
    ".github/workflows/python-suite.yml", ".github/workflows/e2e-pr.yml",
    ".github/workflows/v2-contracts.yml",
    ".github/workflows/e2e.yml",
)
DOCS_PATHS = (
    "docs/releases/2.15.1.md", "docs/hunt-ssh.md", "docs/functionality-reference.md",
    "RELEASES.md", "SECURITY.md", "WALKTHROUGH.md",
)
WORKFLOW_PATHS = (
    ".github/workflows/release.yml", ".github/workflows/scorecard.yml",
    ".github/workflows/codeql.yml", ".github/workflows/image-vulnerabilities.yml",
    ".github/rulesets/main.json", ".github/CODEOWNERS", ".github/dependabot.yml",
)


def test_any_code_path_forces_the_complete_set():
    for path in CODE_PATHS:
        assert scope.path_kind(path) == "code", path
        assert scope.pr_scope([path]) == "code", path
        assert scope.pr_scope([path, *DOCS_PATHS, *WORKFLOW_PATHS]) == "code", path
    # An empty diff is never treated as harmless.
    assert scope.pr_scope([]) == "code"


def test_docs_only_and_workflows_only_changes_skip_the_heavy_set():
    for path in DOCS_PATHS:
        assert scope.pr_scope([path]) == "docs", path
        assert scope.classify_paths([path]) == {"backend": False, "ui": False, "stack": False}
    assert scope.pr_scope(list(DOCS_PATHS)) == "docs"
    for path in WORKFLOW_PATHS:
        assert scope.pr_scope([path]) == "workflows", path
        assert scope.pr_scope([path, *DOCS_PATHS]) == "workflows", path
        assert scope.classify_paths([path]) == {"backend": False, "ui": False, "stack": False}


def test_every_installed_file_is_code():
    # The installer ships these, so a change must regenerate install/MANIFEST.sha256: code.
    installed = [line.split()[1] for line in
                 (ROOT / "install" / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()]
    assert {"README.md", "AGENTS.md"} <= set(installed)
    for path in installed:
        assert scope.path_kind(path) == "code", path


def test_every_workflow_that_defines_a_scoped_job_is_code():
    scoped = {
        f".github/workflows/{path.name}" for path in WORKFLOWS.glob("*.yml")
        if "changes" in (yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs") or {})
    }
    assert scoped, "no workflow scopes its pull-request jobs"
    assert scoped <= scope.SCOPED_CI_FILES
    for path in scope.SCOPED_CI_FILES:
        assert (ROOT / path).is_file(), path
        assert scope.pr_scope([path, "docs/releases/2.15.1.md"]) == "code", path


def test_docs_scope_selects_the_tests_that_read_the_changed_docs():
    release_notes = scope.scoped_test_files(["docs/releases/2.15.1.md"], ROOT)
    for test in (*scope.SCOPED_ALWAYS_TESTS, "tests/test_check_commit_policy.py"):
        assert test in release_notes, test
    readme = scope.scoped_test_files(["README.md"], ROOT)
    assert "tests/test_documentation_policy.py" in readme
    workflows = scope.scoped_test_files([".github/workflows/release.yml"], ROOT)
    for test in ("tests/test_release_workflow_contract.py", "tests/test_v2_ci_contract.py",
                 "tests/test_ci_parallel_checks.py"):
        assert test in workflows, test
    assert all((ROOT / test).is_file() for test in release_notes + readme + workflows)


def test_cli_lists_the_scoped_tests_of_an_actual_diff(tmp_path: Path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "ci@example.test"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "CI"], check=True)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_reads_notes.py").write_text('NOTES = "docs/releases"\n')
    (tmp_path / "tests" / "test_unrelated.py").write_text("x = 1\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "notes.md").write_text("old\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "base"], check=True)
    base = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    (tmp_path / "docs" / "notes.md").write_text("new\n")
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qam", "notes"], check=True)
    head = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True).strip()
    run = [sys.executable, str(SCRIPT), "--base", base, "--head", head]
    assert "scope=docs" in subprocess.check_output(run, cwd=tmp_path, text=True).splitlines()
    listed = json.loads(subprocess.check_output([*run, "--list-tests"], cwd=tmp_path, text=True))
    assert listed == ["tests/test_reads_notes.py"]


def _jobs(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))["jobs"]


def test_changes_job_classifies_only_pull_requests_and_merge_groups():
    for name in ("python-suite.yml", "e2e-pr.yml", "hunt-ssh-acceptance.yml",
                 "data-lifecycle.yml"):
        step = next(step for step in _jobs(name)["changes"]["steps"]
                    if step.get("id") == "scope")
        run = step["run"]
        assert run.splitlines()[0] == "scope=code", name
        assert '"$EVENT" == pull_request || "$EVENT" == merge_group' in run, name
        assert "scripts/ci_smoke_scope.py" in run and "exit 1" in run, name


def test_heavy_jobs_run_for_code_and_required_checks_always_report():
    heavy = {
        "python-suite.yml": ("python-shard", "postgres"),
        "e2e-pr.yml": ("smoke-shard",),
        "hunt-ssh-acceptance.yml": ("ssh-runtime",),
        "data-lifecycle.yml": ("acceptance",),
    }
    for name, job_names in heavy.items():
        jobs = _jobs(name)
        for job in job_names:
            assert jobs[job]["needs"] == "changes", (name, job)
            expected = "needs.changes.outputs.scope == 'code'"
            if job == "smoke-shard":  # and only when a shard has work
                expected += " && needs.changes.outputs.smoke_shards != '[]'"
            elif name == "python-suite.yml" and job in {"python-shard", "postgres"}:
                expected += " && needs.changes.outputs.full_ci == 'true' && needs.changes.outputs.python_mode == 'full'"
            assert jobs[job]["if"] == expected, (name, job)
    # CodeQL is not required: it analyses every language on each push to main and nightly, never
    # on a pull request.
    codeql = yaml.safe_load((WORKFLOWS / "codeql.yml").read_text(encoding="utf-8"))
    triggers = codeql.get("on", codeql.get(True))
    assert "pull_request" not in triggers and "merge_group" not in triggers
    assert triggers["push"]["branches"][0] == "main" and triggers["schedule"]
    assert codeql["jobs"]["analyze"]["strategy"]["matrix"]["language"] == [
        "python", "javascript-typescript", "actions"]
    assert "if" not in codeql["jobs"]["analyze"]
    # The required names run on every pull request and fail unless the change was classified and
    # the jobs its scope requires passed.
    for name, required in (("python-suite.yml", "python-suite"), ("e2e-pr.yml", "smoke")):
        job = _jobs(name)[required]
        assert job["if"] == "${{ always() }}"
        assert "changes" in job["needs"]
        gate = next(step for step in job["steps"] if step.get("name", "").startswith("Require every"))
        assert gate["env"]["CHANGES"] == "${{ needs.changes.result }}"
        assert gate["env"]["SCOPE"] == "${{ needs.changes.outputs.scope }}"
        assert 'if [[ "$CHANGES" != success ]]' in gate["run"]
        assert "unknown change scope" in gate["run"]
    suite = _jobs("python-suite.yml")
    assert "if" not in suite["static-gates"]
    assert suite["scoped-tests"]["if"] == (
        "needs.changes.outputs.scope == 'docs' || needs.changes.outputs.scope == 'workflows' || "
        "(needs.changes.outputs.scope == 'code' && needs.changes.outputs.full_ci != 'true' && "
        "needs.changes.outputs.python_mode == 'full')")
    scoped_steps = {step.get("name"): step for step in suite["scoped-tests"]["steps"]}
    assert "--select-files artifacts/scoped-tests.json" in scoped_steps["Run selected unit and contract tests"]["run"]
    assert "--select-files artifacts/impacted-unit.json" in scoped_steps["Run selected unit and contract tests"]["run"]
    assert "--select-files artifacts/impacted-postgres.json" in scoped_steps["Run impacted database-backed tests"]["run"]
    lint = scoped_steps["Lint every workflow with actionlint"]
    assert lint["if"] == "needs.changes.outputs.scope == 'workflows'"
    assert "sha256sum -c -" in lint["run"]
    assert "commit-policy" in _jobs("commit-policy.yml")
    assert "if" not in _jobs("commit-policy.yml")["commit-policy"]


def test_impacted_python_tests_selects_changed_modules_and_splits_postgres():
    selected = scope.impacted_python_tests(
        ["api/runtime/target_backoff.py", "tests/test_target_ban_probation.py"], ROOT,
    )
    assert "tests/test_target_ban_probation.py" in selected["unit"]
    assert "tests/test_target_backoff.py" in selected["unit"]
    assert "tests/test_install_manifest.py" in selected["unit"]
    assert len(selected["unit"]) <= scope.MAX_IMPACTED_UNIT_FILES
    assert len(selected["postgres"]) <= scope.MAX_IMPACTED_POSTGRES_FILES
    assert not (set(selected["unit"]) & set(selected["postgres"]))


def test_import_closure_follows_sibling_and_path_loaders(tmp_path):
    # shakerscan_mcp.py loads its siblings with _sibling("name"); tests load scripts by path.
    files = {
        "scripts/tool_impl.py": "VALUE = 1\n",
        "scripts/adapter.py": "def _tools():\n    return _sibling('tool_impl')\n",
        "scripts/named.py": "import importlib\nmod = importlib.import_module('scripts.tool_impl')\n",
        "tests/test_by_spec.py": (
            "import importlib.util\nfrom pathlib import Path\n"
            "ROOT = Path(__file__).resolve().parents[1]\n"
            "SPEC = importlib.util.spec_from_file_location('a', ROOT / 'scripts' / 'adapter.py')\n"
        ),
        "tests/test_by_constant.py": (
            "import runpy\nfrom pathlib import Path\n"
            "SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'named.py'\n"
            "runpy.run_path(SCRIPT)\n"
        ),
        "tests/test_by_loader.py": (
            "from importlib.machinery import SourceFileLoader\n"
            "SourceFileLoader('t', 'scripts/tool_impl.py').load_module()\n"
        ),
        "tests/test_unrelated.py": "VALUE = 'tool_impl.py is only prose here'\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    distance = scope._import_dependents(tmp_path, {"scripts/tool_impl.py"})
    assert distance["scripts/adapter.py"] == 1
    assert distance["scripts/named.py"] == 1
    assert distance["tests/test_by_loader.py"] == 1
    assert distance["tests/test_by_spec.py"] == 2
    assert distance["tests/test_by_constant.py"] == 2
    assert "tests/test_unrelated.py" not in distance


def test_mcp_agent_tools_change_selects_the_catalog_tests():
    # A change to the adapter's sibling must run the tests that load the adapter by path.
    selected = scope.impacted_python_tests(["scripts/mcp_agent_tools.py"], ROOT)["unit"]
    assert "tests/test_mcp_agent_catalog.py" in selected
    assert "tests/test_mcp_tool_descriptions.py" in selected


def test_caps_hold_when_direct_importers_exceed_them(monkeypatch, capsys):
    changed = "api/worker.py"
    distance = scope._import_dependents(ROOT, {changed})
    direct = {
        name for name, step in distance.items()
        if step == 1 and name.startswith("tests/") and Path(name).name.startswith("test_")
    }
    monkeypatch.setattr(scope, "MAX_IMPACTED_UNIT_FILES", 6)
    monkeypatch.setattr(scope, "MAX_IMPACTED_POSTGRES_FILES", 2)
    assert len(direct) > 6 + 2, "api/worker.py has more direct test importers than the caps"
    selected = scope.impacted_python_tests([changed], ROOT)
    assert len(selected["unit"]) <= 6
    assert len(selected["postgres"]) <= 2
    # Within the caps the direct tests come first: a name match, then direct importers.
    chosen = set(selected["unit"]) - set(scope.IMPACTED_CORE_TESTS)
    assert chosen and chosen <= direct | scope._name_matched_tests([changed], chosen)
    warning = capsys.readouterr().err
    assert warning.startswith("::warning::")
    assert f"of the {len(direct)} that use a changed module directly" in warning
    assert "run in the full suite on main" in warning


def test_direct_tests_rank_first_and_source_mentions_next(monkeypatch, capsys):
    monkeypatch.setattr(scope, "MAX_IMPACTED_UNIT_FILES", 7)
    monkeypatch.setattr(scope, "MAX_IMPACTED_POSTGRES_FILES", 1)
    changed = "api/operator_auth.py"
    distance = scope._import_dependents(ROOT, {changed})
    direct = {
        name for name, step in distance.items()
        if step == 1 and name.startswith("tests/") and Path(name).name.startswith("test_")
    }
    assert direct, "api/operator_auth.py has direct test importers"
    selected = scope.impacted_python_tests([changed], ROOT)
    chosen = set(selected["unit"]) | set(selected["postgres"])
    assert direct <= chosen
    # Tests that name the module in their source outrank the hundreds that reach it only
    # through another module (api.api), which fill the rest of the budget.
    named = {
        name for name in ("tests/test_hunt_ssh_connect.py", "tests/test_nosqli_verify_capability.py")
        if "operator_auth" in (ROOT / name).read_text(encoding="utf-8")
    } - direct
    assert named <= set(selected["unit"])
    warning = capsys.readouterr().err
    assert "that use a changed module directly" in warning
    assert "run in the full suite on main" in warning


def test_installed_markdown_runs_the_static_gates():
    # The static gates (install manifest check among them) run only for python_mode 'full' or a
    # non-code scope. Installed Markdown is code scope, so it must select 'full', not 'skip'.
    for path in ("README.md", "AGENTS.md", "skills/README.md", "skills/content-discovery/SKILL.md",
                 ".claude/commands/scan.md"):
        assert path in scope.INSTALLED_FILES, path
        assert scope.pr_scope([path]) == "code", path
        assert scope.python_mode([path]) == "full", path
    suite = _jobs("python-suite.yml")
    gates = next(step for step in suite["static-gates"]["steps"]
                 if step.get("name", "").startswith("Verify generated inventories"))
    assert "generate_install_manifest.py --check" in gates["run"]
    assert "steps.changes.outputs.python_mode == 'full'" in gates["if"]


def test_a_skills_markdown_change_runs_the_static_gates_and_the_image_checks():
    path = "skills/web/01-scope-authorization-and-agent-safety.md"
    assert (ROOT / path).is_file()
    assert scope.pr_scope([path]) == "code"
    assert scope.python_mode([path]) == "full"
    assert scope.classify_paths([path])["stack"]


def _dockerfile_copy_sources() -> dict[str, set[str]]:
    """Every build-context COPY/ADD source per Dockerfile, read independently of the script."""
    contexts = {"ui/Dockerfile": "ui"}
    found: dict[str, set[str]] = {}
    for dockerfile in subprocess.check_output(
        ["git", "-c", "safe.directory=*", "ls-files"], cwd=ROOT, text=True
    ).split():
        if "Dockerfile" not in Path(dockerfile).name:
            continue
        context = contexts.get(dockerfile, "")
        for line in (ROOT / dockerfile).read_text(encoding="utf-8").splitlines():
            words = line.split()
            if not words or words[0] not in {"COPY", "ADD"} or any(
                    word.startswith("--from") for word in words):
                continue
            for source in [word for word in words[1:] if not word.startswith("--")][:-1]:
                found.setdefault(dockerfile, set()).add(
                    context if source in {".", "./"} else "/".join(filter(None, (context, source))))
    return found


def test_every_file_copied_into_an_image_is_code_and_runs_the_image_checks():
    sources = _dockerfile_copy_sources()
    assert "THIRD_PARTY_NOTICES.md" in sources["scanner/Dockerfile"]
    tracked = subprocess.check_output(
        ["git", "-c", "safe.directory=*", "ls-files"], cwd=ROOT, text=True
    ).split()
    checked = 0
    for dockerfile, patterns in sources.items():
        for pattern in patterns:
            matched = [path for path in tracked if path == pattern or path.startswith(f"{pattern}/")
                       or (any(c in pattern for c in "*?[") and Path(path).match(pattern))]
            assert matched, (dockerfile, pattern)
            for path in matched[:25]:
                checked += 1
                assert scope.path_kind(path) == "code", (dockerfile, path)
                assert scope.python_mode([path]) != "skip", (dockerfile, path)
                if not dockerfile.startswith("ui/"):
                    assert scope.classify_paths([path])["stack"], (dockerfile, path)
    assert checked > 50
    # Prose that no image or installer ships stays docs.
    assert scope.pr_scope(["CONTRIBUTING.md"]) == "docs"
    assert scope.python_mode(["docs/overview.md"]) == "skip"


def test_dast_and_browser_shards_run_unless_every_change_is_provably_outside_them():
    # Paths each shard exercises select it, alone or mixed with anything else.
    for path in ("api/scan/jobs.py", "api/api.py", "api/worker.py", "api/runtime/x.py",
                 "api/capabilities/x.py", "scanner/scanner_tools/nuclei.py", "scanner/Dockerfile",
                 "db/init.sql", "docker-compose.yml", "scanner.sh", "tests/e2e/run_e2e.py",
                 "tests/e2e/harness.py", ".github/workflows/e2e-pr.yml", "scripts/ci_smoke_scope.py"):
        assert scope.smoke_shards([path])["dast"], path
        assert scope.smoke_shards([path, "api/hunt/run_router.py", "ui/src/a.ts"])["dast"], path
    for path in ("ui/src/lib/labels.ts", "ui/package-lock.json", "api/api.py", "api/hunt/x.py",
                 "db/init.sql", "scanner/Dockerfile.api",
                 "scanner/Dockerfile", "scanner/requirements.lock", "api/scan/contracts.py",
                 "tests/e2e/run_e2e.py", ".github/workflows/e2e-pr.yml"):
        assert scope.smoke_shards([path])["browser"], path
        assert scope.smoke_shards([path, "scanner/scanner_tools/nuclei.py"])["browser"], path
    # Only these provably cannot reach the shard.
    for paths in (["api/hunt/run_router.py"], ["api/ai_gate/x.py"],
                  ["ui/src/lib/labels.ts"], ["tests/e2e/run_hunt_ssh_acceptance.py"],
                  ["docs/overview.md"], ["tests/test_x.py"]):
        assert not scope.smoke_shards(paths)["dast"], paths
    for paths in (["scanner/scanner_tools/nuclei.py"], ["scanner/payloads/x.txt"],
                  ["scanner/wordlists/x.txt"], ["tests/e2e/run_device_physical_acceptance.py"],
                  ["docs/overview.md"], ["tests/test_x.py"]):
        assert not scope.smoke_shards(paths)["browser"], paths
    # Every file an image copies outside those roots selects both shards it can reach.
    for source in scope.IMAGE_COPY_SOURCES:
        if source.startswith("ui") or "*" in source:
            continue
        path = source if (ROOT / source).is_file() else f"{source}/x.py"
        if scope.isolated_e2e_area(path) is None and path not in scope.OTHER_ACCEPTANCE_RUNNERS:
            assert scope.smoke_shards([path])["dast"], path
        if not path.startswith(scope.BROWSER_INDEPENDENT_ROOTS) and \
                path not in scope.BROWSER_INDEPENDENT_FILES:
            assert scope.smoke_shards([path])["browser"], path
