"""The required PR checks run in parallel shards without dropping any check.

`smoke` (e2e-pr.yml) and `python-suite` (python-suite.yml) used to be single jobs taking ~31 and
~12 minutes. Both now fan out to shard jobs and keep their required job as an aggregator. These
contracts pin what makes that safe: the shards select exactly the work the single job selected,
each piece once; the aggregator fails unless every shard passed; and completeness is still judged
over the union of the shards' evidence.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from scripts.merge_e2e_scorecards import MergeError, merge

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SHARDS = ("dast", "core", "browser", "ui")


def _workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def _step(job: dict, name: str) -> dict:
    return next(step for step in job["steps"] if step.get("name") == name)


def _run_e2e_areas() -> list[str]:
    tree = ast.parse((ROOT / "tests" / "e2e" / "run_e2e.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "AREAS" for target in node.targets
        ):
            return [key.value for key in node.value.keys]
    raise AssertionError("run_e2e.py no longer defines AREAS")


def _select(tmp_path, *, shard, event, backend, stack, area, dast="true", browser="true", full_ci="true"):
    step = _step(_workflow("e2e-pr.yml")["jobs"]["smoke-shard"], "Select this shard's work")
    output = tmp_path / f"out-{shard}-{event}-{backend}-{stack}-{area}-{dast}-{browser}-{full_ci}"
    env = {**os.environ, "SHARD": shard, "EVENT": event, "FULL_CI": full_ci, "BACKEND": backend,
           "STACK": stack, "E2E_AREA": area, "DAST": dast, "BROWSER": browser,
           "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=True,
                   capture_output=True, timeout=10)
    return dict(line.split("=", 1) for line in output.read_text().splitlines())


def _areas_for(args: str, areas: list[str]) -> list[str]:
    """What run_e2e.py runs for an argument string (its own --area/--exclude-area rules)."""
    tokens = args.split()
    if not tokens:
        return []
    selected = tokens[tokens.index("--area") + 1]
    excluded = {tokens[i + 1] for i, token in enumerate(tokens) if token == "--exclude-area"}
    chosen = areas if selected == "all" else [selected]
    return [area for area in chosen if area not in excluded]


@pytest.mark.parametrize("event", ["pull_request", "push"])
@pytest.mark.parametrize("area", ["all", "platform", "model_intake", "ai_gate", "dast", "hunt"])
def test_pr_smoke_shards_run_each_selected_area_once(area, event, tmp_path):
    areas = _run_e2e_areas()
    expected = areas if area == "all" else [area]
    ran: list[str] = []
    for shard in SHARDS:
        out = _select(tmp_path, shard=shard, event=event, backend="true",
                      stack="true", area=area)
        shard_areas = _areas_for(out["e2e_args"], areas)
        ran.extend(shard_areas)
        # Each shard that runs acceptance gets the full stack, exactly as the single job did.
        assert out["stack"] == ("true" if shard_areas or shard == "browser" else "false")
    assert sorted(ran) == sorted(expected)  # every selected area, none twice, nothing extra


def test_pr_smoke_shards_keep_the_ui_only_and_merge_queue_scopes(tmp_path):
    for shard in SHARDS:
        ui_only = _select(tmp_path, shard=shard, event="pull_request", backend="false",
                          stack="false", area="all")
        assert ui_only == {"e2e_args": "", "stack": "false"}
        ui_image = _select(tmp_path, shard=shard, event="pull_request", backend="false",
                           stack="true", area="all")
        assert ui_image["e2e_args"] == ""
        assert ui_image["stack"] == ("true" if shard == "browser" else "false")
        queue = _select(tmp_path, shard=shard, event="merge_group", backend="true",
                        stack="true", area="all")
        assert queue == {"e2e_args": "", "stack": "false"}


def test_pr_smoke_scopes_out_only_the_dast_and_browser_shards_a_change_cannot_affect(tmp_path):
    """DAST=false drops only the DAST area; BROWSER=false drops only the real-stack browser run.

    Every other selected area still runs exactly once, and `core` keeps its stack.
    """
    areas = _run_e2e_areas()
    for area in ("all", "platform", "model_intake", "ai_gate", "hunt"):
        expected = [name for name in (areas if area == "all" else [area]) if name != "dast"]
        ran: list[str] = []
        for shard in SHARDS:
            out = _select(tmp_path, shard=shard, event="pull_request", backend="true",
                          stack="true", area=area, dast="false", browser="false")
            shard_areas = _areas_for(out["e2e_args"], areas)
            ran.extend(shard_areas)
            assert out["stack"] == ("true" if shard_areas else "false"), shard
        assert sorted(ran) == sorted(expected), area
    browser_only = _select(tmp_path, shard="browser", event="pull_request", backend="true",
                           stack="true", area="all", dast="false", browser="true")
    assert browser_only == {"e2e_args": "", "stack": "true"}
    # A push to main is classified with --all, which selects both.
    assert "dast=true\nbrowser=true\n" in subprocess.check_output(
        [sys.executable, str(ROOT / "scripts" / "ci_smoke_scope.py"), "--all"], text=True)
    with pytest.raises(subprocess.CalledProcessError):
        _select(tmp_path, shard="dast", event="pull_request", backend="true",
                stack="true", area="all", dast="")


def test_smoke_completeness_gate_requires_dast_whenever_the_dast_shard_ran():
    smoke = _workflow("e2e-pr.yml")["jobs"]["smoke"]
    gate = _step(smoke, "Report actual assertions and validate E2E completeness")
    assert gate["env"]["DAST"] == "${{ steps.changes.outputs.dast }}"
    for area in ("platform", "ai_gate", "model_intake", "hunt"):
        assert f"--require-area {area}" in gate["run"]
    assert 'if [[ "$DAST" == true ]]; then requirements+=(--require-area dast); fi' in gate["run"]
    shard = _step(_workflow("e2e-pr.yml")["jobs"]["smoke-shard"], "Select this shard's work")
    assert shard["env"]["DAST"] == "${{ steps.changes.outputs.dast }}"
    assert shard["env"]["BROWSER"] == "${{ steps.changes.outputs.browser }}"
    changes = _step(_workflow("e2e-pr.yml")["jobs"]["changes"], "Classify the change")
    assert 'python3 scripts/ci_smoke_scope.py --all --event "$EVENT"' in changes["run"]
    assert '"$EVENT" == pull_request || "$EVENT" == merge_group' in changes["run"]
    outputs = _workflow("e2e-pr.yml")["jobs"]["changes"]["outputs"]
    for job in ("smoke-shard", "smoke"):
        classify = _step(_workflow("e2e-pr.yml")["jobs"][job], "Classify changed paths")
        # The jobs reuse the one classification; none reads a diff itself.
        assert "ci_smoke_scope.py" not in classify["run"]
        for key in ("backend", "ui", "stack", "dast", "browser", "e2e_area"):
            assert classify["env"][key.upper()] == f"${{{{ needs.changes.outputs.{key} }}}}"
            assert outputs[key] == f"${{{{ steps.scope.outputs.{key} }}}}"
            assert f'echo "{key}=${key.upper()}"' in classify["run"]


def test_pr_smoke_shard_selection_refuses_an_unknown_area(tmp_path):
    with pytest.raises(subprocess.CalledProcessError):
        _select(tmp_path, shard="core", event="pull_request", backend="true",
                stack="true", area="platform --exclude-area hunt")


def test_required_smoke_job_fails_unless_every_shard_passed():
    workflow = _workflow("e2e-pr.yml")
    shard_job = workflow["jobs"]["smoke-shard"]
    assert shard_job["strategy"]["fail-fast"] is False
    assert shard_job["strategy"]["matrix"]["shard"] == "${{ fromJSON(needs.changes.outputs.smoke_shards) }}"
    assert shard_job["if"] == (
        "needs.changes.outputs.scope == 'code' && needs.changes.outputs.smoke_shards != '[]'")
    smoke = workflow["jobs"]["smoke"]
    assert smoke["needs"] == ["changes", "smoke-shard"]
    assert smoke["if"] == "${{ always() }}"
    require = _step(smoke, "Require every smoke shard to pass")
    assert require["env"]["SHARDS"] == "${{ needs.smoke-shard.result }}"
    assert '"$SHARDS" != success' in require["run"] and "exit 1" in require["run"]
    # With no active shard the shard job must have been skipped, never failed or cancelled.
    assert require["env"]["ACTIVE"] == "${{ needs.changes.outputs.smoke_shards }}"
    assert '"$ACTIVE" == "[]"' in require["run"] and '"$SHARDS" != skipped' in require["run"]
    assert "if" not in require
    names = [step.get("name") for step in smoke["steps"]]
    merge_at = names.index("Merge the shard E2E scorecards")
    assert names.index("Collect the shard E2E scorecards") < merge_at
    assert merge_at < names.index("Report actual assertions and validate E2E completeness")
    merge_step = smoke["steps"][merge_at]
    assert "scripts/merge_e2e_scorecards.py --output artifacts/e2e-scorecard.json" in merge_step["run"]
    for job in (shard_job, smoke):
        assert not job.get("continue-on-error")
        assert not any(step.get("continue-on-error") for step in job["steps"])


def test_every_smoke_shard_builds_the_complete_stack_from_source():
    """The cache only warms layers; each shard still runs the complete ./scanner.sh build."""
    shard_job = _workflow("e2e-pr.yml")["jobs"]["smoke-shard"]
    names = [step.get("name") for step in shard_job["steps"]]
    launch = _step(shard_job, "Start the ShakerScan image build once the cached runtime is restored")
    bake = _step(shard_job, "Restore unchanged image layers from the build cache")
    build = _step(shard_job, "Build ShakerScan images")
    start = _step(shard_job, "Start ShakerScan stack")
    order = [names.index(step["name"]) for step in (launch, bake, build, start)]
    assert order == sorted(order)
    assert bake["uses"].startswith("docker/bake-action@") and len(bake["uses"].split("@")[1]) == 40
    assert bake["with"]["source"] == "."
    assert "./scanner.sh build >" in launch["run"]
    # The status is captured with || so the step's inherited -e cannot skip publishing it;
    # tests/test_ci_background_status.py executes the launcher and the waiter.
    assert '|| rc=$?' in launch["run"] and '"$RUNNER_TEMP/scanner-build.status"' in launch["run"]
    assert 'exit "$status"' in build["run"]
    for step in (launch, bake, build, start):
        assert step["if"] == "steps.shard.outputs.stack == 'true'"
    # Release and candidate images never read the PR smoke cache.
    for name in ("release-candidate.yml", "release.yml", "_build-images.yml", "build-on-main.yml"):
        assert "smoke-image-cache.hcl" not in (WORKFLOWS / name).read_text(encoding="utf-8")
        assert "scope=smoke-" not in (WORKFLOWS / name).read_text(encoding="utf-8")


def test_required_python_suite_fails_unless_every_shard_ran_and_passed():
    workflow = _workflow("python-suite.yml")
    shards = workflow["jobs"]["python-shard"]
    assert shards["strategy"]["fail-fast"] is False
    count = len(shards["strategy"]["matrix"]["shard"])
    assert shards["strategy"]["matrix"]["shard"] == list(range(1, count + 1))
    run = _step(shards, "Run this shard of the complete partitioned Python suite")["run"]
    assert f'--shard "${{{{ matrix.shard }}}}/{count}"' in run
    suite = workflow["jobs"]["python-suite"]
    assert set(suite["needs"]) == {"changes", "python-shard", "static-gates", "postgres", "scoped-tests"}
    assert suite["if"] == "${{ always() }}"
    require = _step(suite, "Require every shard, the static gates and the PostgreSQL job to pass")
    assert require["env"] == {"CHANGES": "${{ needs.changes.result }}",
                              "SCOPE": "${{ needs.changes.outputs.scope }}",
                              "FULL_CI": "${{ needs.changes.outputs.full_ci }}",
                              "PYTHON_MODE": "${{ needs.changes.outputs.python_mode }}",
                              "SHARDS": "${{ needs.python-shard.result }}",
                              "STATIC_GATES": "${{ needs.static-gates.result }}",
                              "POSTGRES": "${{ needs.postgres.result }}",
                              "SCOPED": "${{ needs.scoped-tests.result }}"}
    assert "exit 1" in require["run"] and "if" not in require
    # Code requires full shards on full_ci, and static gates + impacted checks on fast PRs.
    code = require["run"][require["run"].index("code)"):require["run"].index("docs|workflows)")]
    assert '"$SHARDS" != success || "$STATIC_GATES" != success || "$POSTGRES" != success' in code
    assert '"$STATIC_GATES" != success || "$SCOPED" != success' in code
    merge_step = _step(suite, "Prove the shards ran the complete partitioned Python suite once")
    assert f"--merge-shards {count}" in merge_step["run"]
    # The PostgreSQL shards: every one runs its slice, the merge proves they ran every
    # database-backed file once, and only then is the merged report cross-checked, once.
    postgres = workflow["jobs"]["postgres"]
    assert postgres["strategy"]["fail-fast"] is False
    pg_count = len(postgres["strategy"]["matrix"]["shard"])
    assert postgres["strategy"]["matrix"]["shard"] == list(range(1, pg_count + 1)) and pg_count > 1
    pg_run = _step(postgres, "Run every database-backed test with no database skips")["run"]
    assert f'--shard "${{{{ matrix.shard }}}}/{pg_count}"' in pg_run
    names = [step.get("name") for step in suite["steps"]]
    pg_merge = _step(suite, "Prove the PostgreSQL shards ran every database-backed test once")
    assert f"run_postgres_suite.py --artifacts-dir artifacts --merge-shards {pg_count}" in pg_merge["run"]
    cross = "Prove every test the shards skipped for a missing database passed with one"
    assert names.index(pg_merge["name"]) < names.index(cross)
    assert names.index(merge_step["name"]) < names.index(cross)
    assert sum("--cross-check" in step.get("run", "") for step in suite["steps"]) == 1
    for job in workflow["jobs"].values():
        assert not job.get("continue-on-error")
        assert not any(step.get("continue-on-error") for step in job["steps"])


def _card(*areas, gate="pass", revision="abc1234"):
    return {
        "schema_version": "shakerscan-e2e-scorecard/v1",
        "gate": gate,
        "subject": {"source_revision": revision, "build_fingerprint": "f", "scanner_version": revision},
        "areas": [{"area": area, "gate": "pass", "rows": [{"name": f"{area} row", "passed": True}]}
                  for area in areas],
        "total_duration_seconds": 1.5,
    }


def test_merged_scorecard_is_the_union_and_passes_only_if_every_shard_passed():
    merged = merge([("dast", _card("dast")), ("core", _card("platform", "hunt"))])
    assert [area["area"] for area in merged["areas"]] == ["dast", "platform", "hunt"]
    assert merged["gate"] == "pass" and merged["total_duration_seconds"] == 3.0
    assert merged["subject"]["source_revision"] == "abc1234"
    failed = merge([("dast", _card("dast", gate="fail")), ("core", _card("platform"))])
    assert failed["gate"] == "fail"


def test_merge_refuses_duplicate_areas_mixed_deployments_and_empty_input():
    with pytest.raises(MergeError, match="appears in both"):
        merge([("a", _card("hunt")), ("b", _card("hunt"))])
    with pytest.raises(MergeError, match="different deployment"):
        merge([("a", _card("dast")), ("b", _card("hunt", revision="other"))])
    with pytest.raises(MergeError, match="no shard scorecards"):
        merge([])
    with pytest.raises(MergeError, match="records no areas"):
        merge([("a", {**_card("dast"), "areas": []})])


def test_the_completeness_gate_still_rejects_an_area_missing_from_every_shard(tmp_path):
    """A shard that silently dropped an area fails the unchanged summarize gate."""
    cards = []
    for name, areas in (("dast", ("dast",)), ("core", ("platform", "model_intake", "ai_gate"))):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(_card(*areas)))
        cards.append(str(path))
    merged = tmp_path / "artifacts" / "e2e-scorecard.json"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "merge_e2e_scorecards.py"),
                    "--output", str(merged), *cards], check=True, capture_output=True, timeout=10)
    command = [sys.executable, str(ROOT / "scripts" / "summarize_e2e_debt.py"), str(merged)]
    for area in ("platform", "ai_gate", "model_intake", "dast", "hunt"):
        command += ["--require-area", area]
    result = subprocess.run(command, capture_output=True, timeout=10)
    assert result.returncode == 1
    assert "Required area missing: hunt" in json.loads(result.stdout)["validation_errors"]


def _github_if(expression: str, **values: str) -> bool:
    """Evaluate one of this workflow's step conditions (==, !=, &&, ||, parentheses only)."""
    import re
    python = expression
    for name, value in values.items():
        python = python.replace(name, repr(value))
    python = python.replace("&&", " and ").replace("||", " or ")
    assert not re.search(r"[a-z_]+\.[a-z_]+", python.replace("'", " ' ")), python
    return eval(python, {"__builtins__": {}})  # noqa: S307 - fixed workflow text, no names


def test_ui_contracts_run_in_exactly_one_shard_for_every_scope():
    shard_job = _workflow("e2e-pr.yml")["jobs"]["smoke-shard"]
    contracts = _step(shard_job, "Run UI contracts and production build")
    for command in ("npm --prefix ui ci", "npm --prefix ui run test:unit", "npm --prefix ui run build"):
        assert command in contracts["run"]
    for stack in ("true", "false"):
        running = [shard for shard in SHARDS if _github_if(
            contracts["if"], **{"steps.shard.outputs.stack": stack, "matrix.shard": shard})]
        expected = ["ui"] if stack == "true" else ["browser", "ui"]
        assert running == expected, (stack, running)
        mocked = _github_if(_step(shard_job, "Run mocked browser contracts")["if"], **{
            "steps.shard.outputs.stack": stack, "matrix.shard": "browser"})
        # Wherever mocked browser contracts run, the production build runs in the browser shard.
        assert mocked == (stack == "false")


def test_browser_toolchain_install_still_gates_the_shard(tmp_path):
    """The install starts before the image build; its exit status still fails the shard."""
    shard_job = _workflow("e2e-pr.yml")["jobs"]["smoke-shard"]
    names = [step.get("name") for step in shard_job["steps"]]
    start = _step(shard_job, "Install the browser test toolchain while the images build")
    report = _step(shard_job, "Report the browser test toolchain install")
    assert "bash -e -o pipefail -c" in start["run"] and "playwright install chromium" in start["run"]
    assert names.index(start["name"]) < names.index("Build ShakerScan images")
    assert names.index(report["name"]) < names.index("Run real-stack browser acceptance")
    assert start["if"] == report["if"] == _step(shard_job, "Run real-stack browser acceptance")["if"]
    (tmp_path / "browser-toolchain.log").write_text("npm ci failed\n")
    (tmp_path / "browser-toolchain.status").write_text("3\n")
    result = subprocess.run(["bash", "-e", "-c", report["run"]], capture_output=True,
                            env={**os.environ, "RUNNER_TEMP": str(tmp_path)}, timeout=10)
    assert result.returncode == 3
    assert b"npm ci failed" in result.stdout


def test_the_image_build_step_fails_with_the_background_build_status(tmp_path):
    report = _step(_workflow("e2e-pr.yml")["jobs"]["smoke-shard"], "Build ShakerScan images")
    (tmp_path / "scanner-build.log").write_text("build failed in model_intake_overlay\n")
    (tmp_path / "scanner-build.status").write_text("1\n")
    result = subprocess.run(["bash", "-e", "-c", report["run"]], capture_output=True,
                            env={**os.environ, "RUNNER_TEMP": str(tmp_path)}, timeout=10)
    assert result.returncode == 1
    assert b"build failed in model_intake_overlay" in result.stdout


def test_target_instruction_editor_spec_runs_without_the_real_stack():
    """The instruction editor spec is fully mocked; it must run on every UI change, not only
    when the real stack is built (its former dedicated workflow was retired)."""
    spec = (ROOT / "ui" / "tests" / "browser" / "target-skill.spec.ts").read_text(encoding="utf-8")
    assert "pinMockApiOrigin(page)" in spec and "page.route(`${MOCK_API_ORIGIN}/**`" in spec
    shard_job = _workflow("e2e-pr.yml")["jobs"]["smoke-shard"]
    mocked = _step(shard_job, "Run mocked browser contracts")
    assert "target-skill.spec.ts" in mocked["run"].split()


def test_pull_request_runs_cancel_only_their_own_older_runs():
    """A newer push to a pull request cancels its older run; main, merge-queue, scheduled and
    release runs each get their own group, so none of them is ever cancelled or replaced."""
    checked = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        triggers = document.get("on", document.get(True)) or {}
        if "pull_request" not in triggers:
            continue
        concurrency = document.get("concurrency")
        assert concurrency, f"{path.name} has no concurrency group"
        if path.name == "e2e-pr.yml":
            # Main's smoke feeds no release workflow, so rapid merges coalesce to the newest.
            assert concurrency["cancel-in-progress"] == (
                "${{ github.event_name == 'pull_request' || github.event_name == 'push' }}")
            assert "github.event_name == 'push' && github.ref ||" in concurrency["group"]
            assert "format('run-{0}', github.run_id)" in concurrency["group"]  # merge queue
            for workflow in WORKFLOWS.glob("*.yml"):
                text = workflow.read_text(encoding="utf-8")
                assert "e2e-smoke-" not in text or workflow.name == "e2e-pr.yml", workflow.name
            checked.append(path.name)
            continue
        assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}", path.name
        assert concurrency["group"].endswith(
            "${{ github.event_name == 'pull_request' && format('pr-{0}', "
            "github.event.pull_request.number) || format('run-{0}', github.run_id) }}"), path.name
        checked.append(path.name)
    assert {"python-suite.yml", "e2e-pr.yml", "commit-policy.yml"} <= set(checked)
    prefixes = [_workflow(name)["concurrency"]["group"].split("${{")[0] for name in checked]
    assert len(prefixes) == len(set(prefixes)), prefixes
    codeql = _workflow("codeql.yml")
    assert "pull_request" not in codeql.get("on", codeql.get(True))


def _scope_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("ci_smoke_scope", ROOT / "scripts" / "ci_smoke_scope.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_only_shards_with_work_start_and_every_shard_with_work_starts(tmp_path):
    """The `changes` job's shard list equals the shards whose steps would do anything.

    Every started shard must actually execute work, and in full_ci/push mode every shard with
    E2E/stack work starts; in fast PR mode, Docker shards never start and only UI/browser run when
    UI files or UI contracts changed.
    """
    import itertools

    scope = _scope_module()
    assert scope.SMOKE_SHARDS == SHARDS
    shard_job = _workflow("e2e-pr.yml")["jobs"]["smoke-shard"]
    contracts = _step(shard_job, "Run UI contracts and production build")["if"]
    mocked = _step(shard_job, "Run mocked browser contracts")["if"]
    flags = ("true", "false")
    for event, full_ci, backend, ui, stack, dast, browser, area in itertools.product(
            ("pull_request", "push", "merge_group"), (True, False), flags, flags, flags, flags,
            flags, ("all", "hunt", "dast")):
        if backend == "true" and (ui != "true" or stack != "true"):
            continue  # a backend change always selects the UI gates and the stack
        if event == "push" and not full_ci:
            continue  # push to main always runs full_ci
        selection = {"backend": backend == "true", "ui": ui == "true", "stack": stack == "true",
                     "ui_direct": ui == "true" and backend == "false",
                     "ui_contract": ui == "true" and backend == "true",
                     "dast": dast == "true", "browser": browser == "true", "e2e_area": area}
        active = scope.active_smoke_shards(event, selection, full_ci=full_ci)
        run_full_e2e = event == "push" or (full_ci and event != "merge_group")
        for shard in active:
            out = _select(tmp_path, shard=shard, event=event, backend=backend, stack=stack,
                          area=area, dast=dast, browser=browser,
                          full_ci="true" if run_full_e2e else "false")
            values = {"steps.shard.outputs.stack": out["stack"], "matrix.shard": shard}
            work = (out["stack"] == "true" or out["e2e_args"] != ""
                    or _github_if(contracts, **values) or _github_if(mocked, **values))
            assert work, (event, full_ci, selection, shard, out)
        if not run_full_e2e:
            assert "dast" not in active and "core" not in active
            assert all(
                _select(tmp_path, shard=shard, event=event, backend=backend, stack=stack,
                        area=area, dast=dast, browser=browser, full_ci="false")["stack"] == "false"
                for shard in SHARDS
            )
