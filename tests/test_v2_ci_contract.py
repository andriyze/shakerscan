"""Required pre-merge checks retain full gates for backend and focus UI-only work.

`v2-contracts.yml` used to re-run hand-picked slices of the Python suite and the UI checks on every
pull request, the candidate `validate` job ran the complete suite a third time inside the image,
and `certify` ran the E2E areas the PR smoke had already run. These contracts pin the single place
each check now lives.
"""

from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _yaml(name: str) -> dict:
    return yaml.safe_load(_text(name))


def test_required_python_check_runs_full_or_focused_suite_by_change():
    suite = _yaml("python-suite.yml")
    triggers = suite.get("on", suite.get(True))
    assert "pull_request" in triggers
    assert "merge_group" in triggers, "a required check must also run in the merge queue"
    assert triggers["push"]["branches"] == ["main"]
    text = _text("python-suite.yml")
    assert "scripts/run_complete_python_suite.py --artifacts-dir artifacts" in text
    assert "scripts/ci_smoke_scope.py" in text
    assert "steps.changes.outputs.python_mode == 'full'" in text
    assert "Run UI-facing Python contracts" in text
    assert "--require-hashes" in text
    assert "python -m playwright install chromium" in text
    for static_gate in (
        "scripts/generate_capability_inventory.py --check",
        "scripts/generate_install_manifest.py --check",
        "scripts/generate_scan_contract.py --check",
        "scripts/generate_hunt_contract.py --check",
        "scripts/check_installed_import_closure.py",
        "scripts/check_module_size.py",
        "scripts/check_documentation_policy.py",
        "scripts/check_surface_dispositions.py",
        "scripts/check_scan_target_transport.py",
        "scripts/check_undefined_names.py",
    ):
        assert static_gate in text, static_gate
    # The undefined-name gate's tool is installed from its own hash-locked file.
    assert "--require-hashes -r .github/requirements/pyflakes.lock" in text
    assert "name: python-suite-${{ github.event.pull_request.head.sha || github.event.merge_group.head_sha || github.sha }}" in text


def test_v2_contracts_workflow_is_manual_stack_acceptance_only():
    workflow = _yaml("v2-contracts.yml")
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"workflow_dispatch"}, "nothing here may run on a pull request any more"
    assert set(workflow["jobs"]) == {"images-api-ui"}
    text = _text("v2-contracts.yml")
    assert "python -m pytest" not in text
    assert "scripts/run_complete_python_suite.py" not in text
    assert "scripts/release_gates.py" not in text
    assert "./scanner.sh build" in text
    assert "scripts/docker_api_overlay_smoke.sh" in text
    assert "python tests/e2e/run_external_wire_acceptance.py --json" in text
    assert "tests/e2e/run_scan_action_resume.py" in text
    assert "--area model_intake" in text
    image_checkout = next(
        step for step in workflow["jobs"]["images-api-ui"]["steps"]
        if str(step.get("uses", "")).startswith("actions/checkout@")
    )
    assert len(image_checkout["uses"].split("@", 1)[1]) == 40
    assert image_checkout["with"]["fetch-depth"] == 0


def test_pr_smoke_keeps_full_backend_acceptance_and_scopes_ui_only_changes():
    """The pull request runs the gates that used to kill candidates an hour after merge.

    Between 2.0.0 and 2.2.0, 56 of 60 release candidates failed, and the checks that failed them
    (the final-image vulnerability gate, the installed-stack DAST and Model Intake E2E) ran only in
    certification. The PR check runs the selected E2E area on the PR-built stack, against the same
    Juice Shop target certification uses, with only the declared-debt rows tolerated.
    """
    smoke = _text("e2e-pr.yml")
    assert "python3 scripts/ci_smoke_scope.py" in smoke
    assert "steps.shard.outputs.stack == 'true'" in smoke
    areas_step = smoke[smoke.index("Run selected E2E areas on the built stack"):]
    assert "github.event_name != 'merge_group' && steps.changes.outputs.backend == 'true'" in areas_step[:200]
    # The selected areas are split across shards; test_pr_smoke_shards_run_each_selected_area_once
    # proves the split selects exactly what `--area "$E2E_AREA"` selected, each area once.
    assert 'python3 tests/e2e/run_e2e.py "${selection[@]}" --scorecard artifacts/e2e-scorecard.json' in smoke
    assert "COMPOSE_PROFILES=e2e ./scanner.sh start" in smoke
    assert 'SHAKERSCAN_E2E_REQUIRE_NETWORK_WORKER: "true"' in smoke
    assert "SHAKERSCAN_E2E_DAST_TARGET: http://juice-shop:3000" in smoke
    assert "SHAKERSCAN_E2E_HUNT_TARGET: http://juice-shop:3000" in smoke
    assert "SHAKERSCAN_E2E_MODEL_INTAKE_OPERATOR_TOKEN" in smoke
    assert "SHAKERSCAN_RELEASE_DECLARED_DEBT" in smoke
    assert "npm --prefix ui run test:unit" in smoke
    assert "npm --prefix ui run build" in smoke
    assert "npm --prefix ui run test:browser" in smoke
    assert "Run mocked browser contracts" in smoke
    assert "steps.shard.outputs.stack != 'true'" in smoke
    assert "scripts/run_complete_python_suite.py" not in smoke
    assert "node-version: 26" in smoke


def _steps(workflow_name: str, job_name: str) -> list[dict]:
    import yaml

    document = yaml.safe_load(_text(workflow_name))
    return [step for step in document["jobs"][job_name]["steps"] if isinstance(step, dict)]


def test_main_image_gate_applies_the_candidate_vulnerability_gate_in_lockstep():
    """The main image gate and the certification image gate are one policy, pinned in lockstep.

    Pull requests no longer scan the images they build. Every image set main publishes is scanned
    when build-on-main finishes and again nightly (image-vulnerabilities.yml), with the release
    candidate's own job: the same action, severity, fixed-only rule, exit code, waiver policy,
    targets, platforms and per-image skip lists. Any drift between the two fails this test, so the
    main gate cannot quietly become weaker than the release gate; the release keeps its own scan.
    """
    candidate = _yaml("release-candidate.yml")["jobs"]["vulnerability-scan"]
    main = _yaml("image-vulnerabilities.yml")
    scan = main["jobs"]["vulnerability-scan"]
    triggers = main.get("on", main.get(True))
    assert triggers["workflow_run"] == {"workflows": ["Build candidate on main"], "types": ["completed"]}
    assert _yaml("build-on-main.yml")["name"] == "Build candidate on main"
    assert triggers["schedule"] and "workflow_dispatch" in triggers
    assert "pull_request" not in triggers
    assert main["concurrency"]["cancel-in-progress"] is False

    def by_name(job: dict, name: str) -> dict:
        return next(step for step in job["steps"] if step.get("name") == name)

    gate = "Reject high or critical image vulnerabilities"
    certify, ours = by_name(candidate, gate), by_name(scan, gate)
    assert ours["uses"] == certify["uses"]
    assert ours["env"] == certify["env"]
    assert ours["with"] == certify["with"]
    assert not ours.get("continue-on-error") and not scan.get("continue-on-error")
    waivers = "Validate active vulnerability waivers"
    assert by_name(scan, waivers)["run"] == by_name(candidate, waivers)["run"]
    assert "security/image-vulnerability-waivers.json" in by_name(scan, waivers)["run"]
    assert scan["strategy"]["matrix"]["platform"] == candidate["strategy"]["matrix"]["platform"]

    def targets(job: dict) -> dict:
        return {target["name"]: {key: value for key, value in target.items() if key != "digest"}
                for target in job["strategy"]["matrix"]["target"]}

    assert targets(scan) == targets(candidate)
    assert set(targets(scan)) == {"scanner", "api", "model-intake", "ui", "signer"}
    for target in scan["strategy"]["matrix"]["target"]:
        output = target["name"].replace("-", "_") + "_digest"
        assert target["digest"] == f"${{{{ needs.resolve.outputs.{output} }}}}"
    # The waivers are read at the exact source that built the scanned images.
    checkout = by_name(scan, "Checkout waiver policy")
    assert checkout["with"]["ref"] == "${{ needs.resolve.outputs.candidate_sha }}"

    # Pull requests no longer scan the images they build; the release still blocks on its scan.
    smoke = _text("e2e-pr.yml")
    assert "aquasecurity/trivy-action@" not in smoke and ".trivyignore" not in smoke
    promotable = _yaml("release-candidate.yml")["jobs"]["promotable"]
    assert "vulnerability-scan" in promotable["needs"]
    assert "needs.vulnerability-scan.result == 'success'" in promotable["if"]


def test_candidate_validate_reuses_the_main_suite_report_instead_of_rerunning():
    release = _text("release-candidate.yml")
    assert "Reuse the exact-source contract report from the required main check" in release
    assert 'gh run list --workflow=python-suite.yml --branch main --commit "$CANDIDATE_SHA"' in release
    assert 'gh run download "$run_id" -n "python-suite-${CANDIDATE_SHA}"' in release
    # UI-only and metadata-only merges have no complete main report.
    assert release.count("scripts/run_complete_python_suite.py") == 1
    assert "scripts/release_gates.py" not in release
    assert "npm --prefix ui run test:unit" not in release
    assert "npm --prefix ui run build" not in release[:release.index("build-runtime:")]
    assert "npm --prefix ui audit --omit=dev --audit-level=high" in release
    assert "make installed-stack-smoke" in release
    assert "INSTALLED_STACK_SMOKE_E2E" in release


def test_installed_stack_smoke_forwards_its_random_api_port_to_the_cli():
    smoke = (ROOT / "scripts" / "installed_stack_smoke.sh").read_text(encoding="utf-8")
    invocation = smoke[smoke.index('SHAKERSCAN_API="http://127.0.0.1:$API_PORT"'):]
    assert 'SHAKERSCAN_API_PORT="$API_PORT"' in invocation[:500]
    assert 'SHAKERSCAN_E2E_CLI="$BIN_DIR/shakerscan"' in invocation[:500]


def test_model_intake_trust_anchor_lifecycle_is_a_hard_release_gate():
    e2e = (ROOT / "tests" / "e2e" / "run_e2e.py").read_text(encoding="utf-8")
    lifecycle = e2e[e2e.index("# MI-6A/B/C:"):e2e.index("# MI-7:")]
    assert "sc.xfail" not in lifecycle
    assert 'sc.error("MI-6 durable trust-anchor lifecycle", e)' in lifecycle
    expected = (
        "MI-6 caller cannot supply its own trust anchor",
        "MI-6A expired and wrong durable anchors do not verify",
        "MI-6B operator-created durable anchor verifies exact signature",
        "MI-6C deactivated durable anchor stops verification",
    )
    # The PR smoke produces its scorecards in parallel shard jobs; the required `smoke` job waits
    # for them, merges them, and gates the union. The other two produce and gate in one job.
    for workflow, job, producer_job in (("e2e.yml", "e2e", "e2e"),
                                        ("e2e-pr.yml", "smoke", "smoke-shard"),
                                        ("release-candidate.yml", "certify", "certify")):
        steps = _steps(workflow, job)
        gate = next(step for step in steps
                    if "scripts/summarize_e2e_debt.py" in step.get("run", "")
                    and "--require-pass" in step["run"])
        assert not gate.get("continue-on-error"), workflow
        for name in {job, producer_job}:
            assert not _yaml(workflow)["jobs"][name].get("continue-on-error"), workflow
        assert gate.get("if") in (
            None,
            "always()",
            "${{ always() && needs.changes.outputs.full_ci == 'true' && github.event_name != 'merge_group' && steps.changes.outputs.backend == 'true' }}",
        )
        assert "|| true" not in gate["run"] and "set +e" not in gate["run"]
        for check in expected:
            assert f"--require-pass 'model_intake:{check}'" in gate["run"]
            assert check in e2e  # These are real assertions, not imaginary scorecard labels.
        if producer_job == job:
            candidates = steps[:steps.index(gate)]
        else:
            needs = _yaml(workflow)["jobs"][job]["needs"]
            assert producer_job in ([needs] if isinstance(needs, str) else needs), workflow
            candidates = _steps(workflow, producer_job)
        producers = [step for step in candidates
                     if "tests/e2e/run_e2e.py --area " in step.get("run", "")
                     or 'tests/e2e/run_e2e.py "${selection[@]}"' in step.get("run", "")
                     or ("make installed-stack-smoke" in step.get("run", "")
                         and step.get("env", {}).get("INSTALLED_STACK_SMOKE_E2E") == "1")]
        assert producers and all(not step.get("continue-on-error") for step in producers)


def test_full_release_e2e_accepts_only_exact_main_candidates():
    text = _text("e2e.yml")
    # The candidate must be reachable from the protected default branch; the historical `v2`
    # integration branch is stale and would reject every current candidate.
    assert 'description: "Exact approved commit SHA on main"' in text
    assert "refs/heads/main:refs/remotes/origin/main" in text
    assert 'git merge-base --is-ancestor "$candidate_sha" origin/main' in text
    assert "origin/v2" not in text


def test_release_candidate_requires_candidate_image_external_wire_acceptance():
    text = _text("release-candidate.yml")
    assert "Enforce candidate-image external wire ceilings" in text
    assert "python tests/e2e/run_external_wire_acceptance.py" in text
    assert '--worker-container "$worker_name" --json' in text
    assert "artifacts/release-external-wire.json" in text
    assert 'test "$(jq -r \'.status\' artifacts/release-external-wire.json)" = passed' in text
    assert 'test "$(jq -r \'.tool_count\' artifacts/release-external-wire.json)" = 10' in text


def test_platform_pool_gate_requires_default_network_capacity_in_ci():
    """Launcher startup provides network capacity; CI requires that pool to be ready.

    Explicitly opted-out installations can still gate their remaining pools, while CI
    checks the default launcher startup including its dedicated network worker.
    """
    e2e = (ROOT / "tests" / "e2e" / "run_e2e.py").read_text(encoding="utf-8")
    gate = e2e[e2e.index("readiness_deadline = _time.monotonic()"):]
    gate = gate[:gate.index("P-4 Fleet and workers surfaces")]
    assert "['web_dast', 'agent_tool', 'model_intake']" in gate
    assert "SHAKERSCAN_E2E_REQUIRE_NETWORK_WORKER" in gate
    assert "pool_names.append('device')" in gate
    assert 'all(pool.get("current", 0) > 0 and pool.get("status") == "ready" for pool in required_pools)' in gate
    assert 'isinstance(device_pool.get("status"), str)' in gate
    assert 'device_pool.get("status") in {"ready", "disabled"}' not in gate
