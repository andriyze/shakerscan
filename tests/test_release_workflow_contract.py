from pathlib import Path
import fnmatch
import re
import shlex

import yaml

from api.runtime.capability_registry import CAPABILITY_REGISTRY
from scripts import verify_installed_runtime

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / ".github" / "workflows" / "release-candidate.yml"
PROMOTION = ROOT / ".github" / "workflows" / "release.yml"
STABLE = ROOT / ".github" / "workflows" / "promote-stable.yml"
CODEQL = ROOT / ".github" / "workflows" / "codeql.yml"
PUBLIC_SMOKE = ROOT / "scripts" / "public_install_smoke.sh"


def test_installed_runtime_verifier_matches_the_canonical_capability_schema():
    verify_installed_runtime._verify_candidate_capability(CAPABILITY_REGISTRY)


def test_candidate_build_cannot_publish_release_or_stable_aliases():
    text = CANDIDATE.read_text(encoding="utf-8")

    assert "push:\n    tags:" not in text
    assert "candidate-${{ needs.meta.outputs.candidate_sha }}-${{ github.run_id }}" in text
    assert "gh release create" not in text
    assert 'imagetools create -t "${SCANNER_IMAGE}:${VERSION}"' not in text
    assert 'imagetools create -t "${SCANNER_IMAGE}:latest"' not in text
    assert "shakerscan-release-candidate/v1" in text
    assert "shakerscan-release-candidate/v2" in text
    assert "e2e_run_id:" not in text
    assert "codeql_run_id:" in text
    assert "parity_run_id:" in text
    # The name is unique on purpose: a stale default-setup record is also called "CodeQL", which
    # makes `gh --workflow CodeQL` ambiguous and made the 2.0.1 re-dispatch chain hang.
    assert 'verify_run "$CODEQL_RUN_ID" "CodeQL analysis"' in text
    assert (ROOT / ".github" / "workflows" / "codeql.yml").read_text().startswith("name: CodeQL analysis\n")
    assert 'if [[ -n "$PARITY_RUN_ID" ]]; then' in text
    assert 'verify_run "$PARITY_RUN_ID" "V2 Scan parity (real fleet)"' in text
    assert '"not_run_optional_boundary"' not in text  # recorded by the certifier, not forged here
    assert "Verify signed candidate provenance" in text
    assert "final-multiarch-image-digests" in text
    assert "release-candidate-uncertified-" in text
    assert "Certify final manifest digests" in text
    assert "scripts/certify_release_receipt.py" in text
    assert "INSTALLED_STACK_SMOKE_E2E" in text
    assert "INSTALLED_STACK_SMOKE_DAST_RECALL_JSON" in text
    assert "INSTALLED_STACK_SMOKE_FAULT_DIR" in text
    assert "INSTALLED_STACK_SMOKE_E2E_EXCLUDE_AREAS" not in text
    assert "--exclude-program model_intake" not in text
    assert text.count("make installed-stack-smoke") == 1
    assert text.count("scripts/upgrade_smoke.sh") == 1
    assert "CANDIDATE_IMAGE_DIGEST" in text


def test_codeql_matrix_concurrency_is_scoped_to_the_matrix_job():
    text = CODEQL.read_text(encoding="utf-8")
    job_marker = "  analyze:\n"
    job_start = text.index(job_marker)

    assert "concurrency:" not in text[:job_start]
    assert "    concurrency:\n" in text[job_start:]
    assert "group: codeql-${{ github.ref }}-${{ github.sha }}-${{ matrix.language }}" in text[job_start:]
    # The release candidate needs the successful run of its exact main SHA: never cancel one.
    assert "cancel-in-progress: false" in text[job_start:]


def test_release_promotion_reuses_candidate_digests_without_physical_gate():
    text = PROMOTION.read_text(encoding="utf-8")

    assert "environment: release-promotion" not in text
    assert "candidate_run_id:" in text
    assert "acceptance_receipt_sha256:" not in text
    assert "ACCEPTANCE_NODE_COUNT" not in text
    assert 'shakerscan_fleet_acceptance_v1' not in text
    assert "gh run download" in text
    assert 'actual="$(docker buildx imagetools inspect' in text
    assert 'docker buildx imagetools create -t "${image}:${VERSION}" "${image}@${expected}"' in text
    assert 'existing="$(docker buildx imagetools inspect' in text
    assert "docker build " not in text
    assert ":latest" not in text
    assert "Reverify signed candidate provenance" in text
    assert 'shakerscan-release-candidate/v2' in text
    assert '.certification.status == "pass"' in text
    assert "scripts/validate_promotion_receipt.py --receipt" in text
    assert '[.certification.checks[] == "pass"]' not in text


def test_promotion_signs_and_attaches_the_candidates_sboms_without_regenerating_them():
    """Promotion copies, signs and attaches. The SBOMs come from the candidate run, bound to the
    certified receipt before anything is signed or tagged; release.yml runs no cataloger."""
    text = PROMOTION.read_text(encoding="utf-8")
    assert "release_sbom_stage2.py" not in text
    assert "./.github/actions/sbom-tools" not in text
    assert "release_sbom.py engine" not in text
    assert '--name "release-sbom-${VERSION}-${CANDIDATE_SHA}"' in text
    assert "test ! -e release-sbom/sbom-index.sigstore.json" in text
    bind = "release_sbom.py verify --directory release-sbom --receipt release-candidate-receipt.json"
    assert bind in text
    for later in ("Attest release SBOM index", "Pack the SBOM archive", "Attest the SBOM archive",
                  "Verify registry digests and publish immutable version tags", "gh release create"):
        assert text.index(bind) < text.index(later), later
    assert text.index("Attest release SBOM index") < text.index("Pack the SBOM archive")
    assert text.index("Attest the SBOM archive") < text.index("Verify registry digests and publish immutable version tags")
    # The index, the archive, and the index again from an extracted copy of the archive.
    assert text.count('--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml"') == 3
    assert "--archive \"release-sbom-archive/shakerscan-${VERSION}-sbom.tar.gz\" --receipt release-candidate-receipt.json" in text
    # The two files code reads stay loose, under their exact names.
    assert "release-image-lock.env release-candidate-receipt.json \\\n" in text
    assert "release-sbom/*" not in text.split("- name: Create provenance-rich GitHub release", 1)[1]
    # The archive is checked the way docs/sbom.md tells a reader to, on an extracted copy, before
    # anything is tagged or attached.
    document = yaml.safe_load(text)
    steps = {step.get("name"): step.get("run", "") for step in document["jobs"]["promote"]["steps"]}
    reader = steps["Preserve and verify the SBOM archive signature bundle"]
    for command in ('sha256sum --check --strict "shakerscan-${VERSION}-sbom.tar.gz.sha256"',
                    'tar -xzf "$archive" -C "$extracted"',
                    'gh attestation verify "$extracted/sbom-index.json"',
                    '--bundle "$extracted/sbom-index.sigstore.json"',
                    'release_sbom.py verify --directory "$extracted" --receipt release-candidate-receipt.json'):
        assert command in reader, command
    assert reader.index('tar -xzf "$archive"') < reader.index('gh attestation verify "$extracted/sbom-index.json"')


# What a release carries. The installer reads the lock; promote-stable reads the lock and the
# published-release receipt; downstream consumers read the lock and the certified receipt as loose
# assets. Every SBOM file travels inside the one signed archive.
RELEASE_ASSETS = {
    "release-image-lock.env",
    "release-candidate-receipt.json",
    "public-smoke-receipt.json",
    "shakerscan-${VERSION}-sbom.tar.gz",
    "shakerscan-${VERSION}-sbom.tar.gz.sha256",
    "shakerscan-${VERSION}-sbom.tar.gz.sigstore.json",
}
_GH_RELEASE_VALUE_OPTIONS = {"--target", "--title", "--notes", "--notes-file", "--repo", "-R", "--generate-notes-start-tag"}


def _uploaded_release_files(workflow: Path, *, tag: str) -> list[str]:
    """Every file path a workflow passes to `gh release create` or `gh release upload`."""
    document = yaml.safe_load(workflow.read_text(encoding="utf-8"))
    files = []
    for job in document["jobs"].values():
        for step in job.get("steps", []):
            run = step.get("run", "").replace("\\\n", " ")
            for line in run.splitlines():
                words = shlex.split(line.strip(), comments=True) if "gh release" in line else []
                if words[:3] not in (["gh", "release", "create"], ["gh", "release", "upload"]):
                    continue
                arguments, skip = [], False
                for word in words[3:]:
                    if skip:
                        skip = False
                    elif word in _GH_RELEASE_VALUE_OPTIONS:
                        skip = True
                    elif not word.startswith("-"):
                        arguments.append(word)
                assert arguments[0] == tag, arguments
                files.extend(arguments[1:])
    return files


def test_a_release_attaches_exactly_six_assets_and_no_loose_sbom_file():
    uploaded = _uploaded_release_files(PROMOTION, tag="v${VERSION}")
    names = [path.rsplit("/", 1)[-1] for path in uploaded]
    assert len(names) == len(set(names)) == 6, names
    assert set(names) == RELEASE_ASSETS
    for path in uploaded:
        assert not any(character in path for character in "*?["), f"globbed release asset: {path}"
        assert not path.startswith("release-sbom/"), path
        name = path.rsplit("/", 1)[-1]
        for pattern in ("*.spdx.json", "*.cdx.json", "sbom-*"):
            assert not fnmatch.fnmatch(name, pattern), f"loose SBOM file attached: {path}"
    # The archive files come from the directory whose three files were verified above.
    archive_paths = [path for path in uploaded if path.startswith("shakerscan-") or "/shakerscan-" in path]
    assert archive_paths and all(path.startswith("release-sbom-archive/") for path in archive_paths)


def test_a_client_release_attaches_its_distributions_and_the_sbom_archive_only():
    uploaded = _uploaded_release_files(CLIENT_PUBLISH, tag="$GITHUB_REF_NAME")
    assert uploaded == [
        "dist/*",
        "release-sbom-archive/shakerscan-${VERSION}-sbom.tar.gz",
        "release-sbom-archive/shakerscan-${VERSION}-sbom.tar.gz.sha256",
        "release-sbom-archive/shakerscan-${VERSION}-sbom.tar.gz.sigstore.json",
    ]
    text = CLIENT_PUBLISH.read_text(encoding="utf-8")
    assert "release-sbom/*" not in text
    assert '--archive "release-sbom-archive/shakerscan-${VERSION}-sbom.tar.gz" --dist dist' in text
    assert text.count('--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/publish-client.yml"') == 3
    assert 'release_sbom.py verify --directory "$extracted" --dist dist' in text
    # Packed, signed and checked before anything reaches PyPI.
    for step in ("Pack the client SBOM archive", "Attest the client SBOM archive",
                 "Preserve and verify the client SBOM archive signature bundle"):
        assert text.index("Attest client SBOM index") < text.index(step) < text.index("- name: Publish to PyPI"), step


def test_the_published_release_check_runs_after_promotion_and_attaches_its_receipt():
    document = yaml.safe_load(PROMOTION.read_text(encoding="utf-8"))
    job = document["jobs"]["published-check"]
    assert job["needs"] == "promote"
    assert job["permissions"] == {"contents": "write"}
    runs = [step.get("run", "") for step in job["steps"]]
    assert any('scripts/public_install_smoke.sh "$VERSION" public-smoke-receipt.json' in run for run in runs)
    assert any('gh release upload "v${VERSION}" public-smoke-receipt.json' in run for run in runs)
    for step in job["steps"]:
        if step.get("uses", "").startswith("actions/checkout"):
            assert step["with"]["persist-credentials"] is False
    # It runs downloaded installer code, so it never holds the registry push credentials.
    assert "DOCKERHUB_TOKEN" not in str(job) and "DOCKERHUB_USERNAME" not in str(job)


def test_the_candidate_exports_sboms_and_only_promotable_publishes_the_receipt():
    document = yaml.safe_load(CANDIDATE.read_text(encoding="utf-8"))
    jobs = document["jobs"]
    sbom = jobs["sbom"]
    assert set(sbom["needs"]) == {"meta", "merge"}
    assert sbom["permissions"] == {"contents": "read"}
    sbom_runs = "\n".join(step.get("run", "") for step in sbom["steps"])
    assert "release_sbom.py engine --uncertified-candidate" in sbom_runs
    assert "release_sbom_stage2.py" in sbom_runs
    assert any(step.get("uses") == "./.github/actions/sbom-tools" for step in sbom["steps"])
    assert "actions/attest" not in str(sbom["steps"])

    promotable = jobs["promotable"]
    gates = {"certify", "installed-upgrade", "upgrade-path", "vulnerability-scan", "sbom"}
    assert gates <= set(promotable["needs"])
    for gate in gates:
        assert f"needs.{gate}.result == 'success'" in promotable["if"], gate
    assert "release_sbom.py verify --directory release-sbom --receipt" in str(promotable["steps"])

    ready = "release-candidate-${{ needs.meta.outputs.version }}-${{ needs.meta.outputs.candidate_sha }}"
    publishers = [name for name, job in jobs.items()
                  for step in job.get("steps", [])
                  if step.get("uses", "").startswith("actions/upload-artifact") and step["with"]["name"] == ready]
    assert publishers == ["promotable"]
    assert set(jobs["certify"]["needs"]) == {"meta", "merge"}


def test_the_candidate_reuses_the_exact_sha_database_report_from_main():
    document = yaml.safe_load(CANDIDATE.read_text(encoding="utf-8"))
    steps = document["jobs"]["validate"]["steps"]
    contract = next(step for step in steps if step["name"].startswith("Reuse the exact-source contract report"))
    assert contract["id"] == "main_suite"
    assert 'echo "run_id=${run_id}" >> "$GITHUB_OUTPUT"' in contract["run"]
    database = next(step for step in steps if "database-backed test" in step["name"])
    assert database["env"]["MAIN_SUITE_RUN_ID"] == "${{ steps.main_suite.outputs.run_id }}"
    run = database["run"]
    # Only the same successful python-suite run of this exact SHA, and only a report with no
    # database skips, is reused; otherwise the tests run here.
    assert '-n "python-suite-postgres-${CANDIDATE_SHA}"' in run
    assert "run_postgres_suite.py --verify artifacts/postgres/postgres-python.xml" in run
    assert run.index("exit 0") < run.index("scripts/run_postgres_suite.py --artifacts-dir artifacts/postgres")
    # certify still re-verifies and cross-checks whichever report it got.
    certify = str(document["jobs"]["certify"]["steps"])
    assert "run_postgres_suite.py --verify artifacts/certification/postgres-python.xml" in certify
    assert "--cross-check" in certify


def test_stable_channel_is_separate_last_step():
    text = STABLE.read_text(encoding="utf-8")

    assert "environment: stable-promotion" not in text
    assert "smoke_receipt_sha256:" in text
    assert "install/STABLE_VERSION" in text
    assert "public-smoke-receipt.json" in text
    assert "sha256sum --check --strict" in text
    assert "shakerscan-public-smoke/v3" in text
    assert "shakerscan-public-smoke/v2" not in text
    assert ".scope_exclusions == []" in text
    assert '.method == "published-release-check"' in text
    for check in PUBLISHED_CHECKS:
        assert f'.checks.{check} == "pass"' in text
    assert "model_intake_local_session" not in text
    assert "model_intake_browser_session" not in text
    assert "firecracker_command" not in text
    assert 'imagetools create -t "${image}:latest"' in text
    assert "docker build " not in text


PUBLISHED_CHECKS = (
    "receipt_lock_binding",
    "tag_source",
    "published_digests",
    "manifest_pull",
    "image_identity",
    "installer_resolution",
)


def test_published_check_records_every_check_promote_stable_requires():
    text = PUBLIC_SMOKE.read_text(encoding="utf-8")

    assert 'schema_version: "shakerscan-public-smoke/v3"' in text
    assert "scope_exclusions: []" in text
    for check in PUBLISHED_CHECKS:
        assert f'    {check}: "pass"' in text
    # It checks the published bytes; it never starts a stack.
    assert " start -y" not in text
    assert "SHAKERSCAN_START=0" in text
    assert "/model-intake/" not in text


def test_clean_candidate_build_retries_only_pinned_base_downloads():
    workflow = CANDIDATE.read_text(encoding="utf-8")
    dockerfile = (ROOT / "scanner" / "Dockerfile").read_text(encoding="utf-8")
    pinned_bases = [
        line.removeprefix("FROM ").split(" AS ", 1)[0]
        for line in dockerfile.splitlines()
        if line.startswith("FROM golang:") or line.startswith("FROM mcr.microsoft.com/playwright/")
    ]

    assert len(pinned_bases) == 2
    assert all("@sha256:" in image for image in pinned_bases)
    assert all(image in workflow for image in pinned_bases)
    assert "scripts/retry-command.sh docker build" not in workflow
    assert "scripts/retry-command.sh scripts/selftest-model-intake-guest.sh" not in workflow
    assert workflow.count("scripts/retry-command.sh timeout 300 docker pull") == 2


def test_certify_timeout_covers_the_thorough_scan_ceiling_plus_certification_overhead():
    """The certify job runs the thorough Juice Shop benchmark on the final images.

    2.2.0 raised the thorough wall ceiling to 180 minutes while certify kept a 120-minute limit,
    so a benchmark scan that did not exhaust its work early would have timed the release out
    instead of failing on quality. The floor is derived from the budget contract, not typed by
    hand, so the next ladder change trips this test rather than the next release.
    """
    import math

    import yaml

    from api.scan.contracts import BUDGET_PROFILES

    document = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release-candidate.yml").read_text(encoding="utf-8")
    )
    certify_limit = int(document["jobs"]["certify"]["timeout-minutes"])
    thorough_wall_minutes = math.ceil(BUDGET_PROFILES["thorough"].max_tool_wall_seconds / 60)
    # E2E areas, two upgrade rehearsals, fault receipts, benchmark scoring, and image pulls.
    certification_overhead_minutes = 60
    assert certify_limit >= thorough_wall_minutes + certification_overhead_minutes, (
        f"certify timeout {certify_limit} min cannot cover the thorough ceiling "
        f"{thorough_wall_minutes} min plus {certification_overhead_minutes} min of certification"
    )
    # GitHub-hosted runners cap a job at 360 minutes; stay inside it.
    assert certify_limit <= 360


def test_certification_requires_upgrading_a_real_installed_stable_release():
    """A candidate is certified only after it upgraded an installed stable release and rolled back.

    The 2.5.6 -> PostgreSQL 18 work showed what nothing else exercised: the hosted installer's pinned
    rollback was broken and a rollback's writes could be silently dropped. Both were only visible on a
    real install, so that run is a certification prerequisite, not an optional report.
    """
    document = yaml.safe_load(CANDIDATE.read_text(encoding="utf-8"))
    jobs = document["jobs"]
    assert jobs["installed-upgrade"]["uses"] == "./.github/workflows/installed-upgrade.yml"
    # Certification runs beside it; the promotion-ready receipt waits for it.
    assert "installed-upgrade" in jobs["promotable"]["needs"]
    assert "needs.installed-upgrade.result == 'success'" in jobs["promotable"]["if"]
    called = yaml.safe_load((ROOT / ".github" / "workflows" / "installed-upgrade.yml").read_text(encoding="utf-8"))
    steps = called["jobs"]["installed-upgrade"]["steps"]
    assert any("scripts/installed_upgrade_smoke.sh" in step.get("run", "") for step in steps)
    script = (ROOT / "scripts" / "installed_upgrade_smoke.sh").read_text(encoding="utf-8")
    # The rollback goes through the installer an operator uses, pinned to the stable version.
    assert 'SHAKERSCAN_INSTALL_VERSION="$BASELINE_VERSION"' in script and 'sh "$ROOT/install/index.sh"' in script
    # Only same-major upgrades are tested; the PostgreSQL 16 -> 18 migration has unit tests only.
    assert '[ "$BASELINE_MAJOR" = "$CANDIDATE_MAJOR" ] || fail' in script
    assert "a same-major upgrade migrated" in script


LAUNCHER_IMAGE_OVERRIDES = ("SCANNER_IMAGE", "API_IMAGE", "UI_IMAGE", "SIGNER_IMAGE", "MODEL_INTAKE_IMAGE")


def test_the_installed_upgrade_runs_the_locked_images_not_inherited_overrides():
    """The launcher reads these five names as operator overrides that win over a release image lock.

    installed-upgrade.yml exported them (bare repository names) to the whole job, so the 2.6.0
    candidate's upgrade ran the untagged images, i.e. latest = the 2.5.6 stable, on 2.6.0 runtime
    files: the API refused the identity mismatch and certification failed. They belong to the step
    that writes the lock, and the smoke clears them before it drives the launcher.
    """
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "installed-upgrade.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["installed-upgrade"]
    for scope in (workflow.get("env") or {}, job.get("env") or {}):
        assert not set(LAUNCHER_IMAGE_OVERRIDES) & set(scope)
    for step in job["steps"]:
        names = set(step.get("env") or {}) & set(LAUNCHER_IMAGE_OVERRIDES)
        if "scripts/installed_upgrade_smoke.sh" in step.get("run", ""):
            assert not names
        if step.get("name") == "Write the candidate image lock":
            assert names == set(LAUNCHER_IMAGE_OVERRIDES)
    script = (ROOT / "scripts" / "installed_upgrade_smoke.sh").read_text(encoding="utf-8")
    cleared = script.index("unset " + " ".join(LAUNCHER_IMAGE_OVERRIDES))
    assert cleared < script.index('note "1. install')


def test_certification_requires_the_seeded_upgrade_path_sweep():
    """A clean install runs every schema statement; an upgraded database runs only the startup
    migrations. 2.8.2 added a column on the fresh-database path only, so every upgraded install
    answered POST /discovery with 500 while the clean-install smoke passed. The upgrade-path gate
    (seeded previous release -> candidate, every GET plus the main writes) blocks certification.
    """
    document = yaml.safe_load(CANDIDATE.read_text(encoding="utf-8"))
    jobs = document["jobs"]
    assert jobs["upgrade-path"]["uses"] == "./.github/workflows/upgrade-path.yml"
    assert set(jobs["upgrade-path"]["needs"]) == {"meta", "merge"}
    assert "upgrade-path" in jobs["promotable"]["needs"]
    assert "needs.upgrade-path.result == 'success'" in jobs["promotable"]["if"]
    called = yaml.safe_load((ROOT / ".github" / "workflows" / "upgrade-path.yml").read_text(encoding="utf-8"))
    job = called["jobs"]["upgrade-path"]
    # Every baseline must pass: one failed upgrade source is not outvoted by another.
    assert job["strategy"]["fail-fast"] is False
    assert "fromJSON(needs.baselines.outputs.versions)" in job["strategy"]["matrix"]["baseline"]
    run_steps = [step for step in job["steps"] if "scripts/upgrade_path_smoke.sh" in step.get("run", "")]
    assert len(run_steps) == 1
    assert run_steps[0]["env"]["CANDIDATE_IMAGE_LOCK"] == "artifacts/candidate/release-image-lock.env"
    assert not set(LAUNCHER_IMAGE_OVERRIDES) & set(run_steps[0]["env"])
    for scope in (called.get("env") or {}, job.get("env") or {}):
        assert not set(LAUNCHER_IMAGE_OVERRIDES) & set(scope)
    # The job never holds a write token or the push credentials.
    assert called["permissions"] == {"contents": "read", "actions": "read"}
    # YAML 1.1 reads the bare key `on` as True.
    assert "pull_request_target" not in called.get("on", called.get(True))
    for step in job["steps"] + called["jobs"]["baselines"]["steps"]:
        if step.get("uses", "").startswith("actions/checkout"):
            assert step["with"]["persist-credentials"] is False
    script = (ROOT / "scripts" / "upgrade_path_smoke.sh").read_text(encoding="utf-8")
    assert script.index("unset " + " ".join(LAUNCHER_IMAGE_OVERRIDES)) < script.index("== 1. install")
    # The candidate goes in through this tree's real installer, not a file copy.
    assert 'SHAKERSCAN_RAW_BASE="file://$ROOT"' in script and 'sh "$SMOKE_ROOT/candidate-index.sh"' in script
    # Every locked image must be present, except the Model Intake images of an install that turned
    # the module off: the launcher never pulls those.
    assert "locked_pattern='^[A-Z_]*_IMAGE='" in script
    assert "! grep -qx 'SHAKERSCAN_MODEL_INTAKE_ENABLED=false' \"$RUNTIME/.env\" || " \
        "locked_pattern='^(SCANNER|API|UI)_IMAGE='" in script


CLIENT_PUBLISH = ROOT / ".github" / "workflows" / "publish-client.yml"
CLIENT_RELEASE_CONDITION = (
    "github.event_name == 'push' && github.ref_type == 'tag' && startsWith(github.ref_name, 'client-v') "
    "&& needs.build.outputs.publishable == 'true'"
)


def _evaluate(expression: str, context: dict[str, str]):
    """Evaluate the `a == 'x' && startsWith(b, 'y')` subset the client workflow's gates use.

    Anything else (`||`, `!`, parentheses beyond startsWith, another function) is refused, so a
    gate cannot gain an alternative path past these tests by being written differently.
    """
    expression = expression.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-2].strip()
    assert "||" not in expression and "!" not in expression, expression
    for term in (part.strip() for part in expression.split("&&")):
        starts = re.fullmatch(r"startsWith\(([\w.]+), '([^']*)'\)", term)
        equals = re.fullmatch(r"([\w.]+) == '([^']*)'", term)
        assert starts or equals, f"unsupported gate term: {term}"
        if starts and not context.get(starts.group(1), "").startswith(starts.group(2)):
            return False
        if equals and context.get(equals.group(1), "") != equals.group(2):
            return False
    return True


def test_client_publishes_only_from_a_checked_client_tag_push():
    """PyPI, the GitHub release and the formula run only for a pushed client-v* tag that passed
    the on-main and version checks. A manual run, from any branch or tag, builds and tests only:
    it once took a `publish` input that skipped both checks, which run for tags alone.
    """
    workflow = yaml.safe_load(CLIENT_PUBLISH.read_text(encoding="utf-8"))
    triggers = workflow.get("on", workflow.get(True))  # YAML 1.1 reads the bare key `on` as True.
    assert triggers["push"] == {"tags": ["client-v*"]}
    assert not (triggers["workflow_dispatch"] or {}).get("inputs")
    assert "inputs." not in CLIENT_PUBLISH.read_text(encoding="utf-8")
    jobs = workflow["jobs"]

    def releases(job):
        for step in job.get("steps", []):
            run = step.get("run", "")
            if (step.get("uses", "").startswith("pypa/gh-action-pypi-publish") or "gh release create" in run
                    or "git push" in run):
                return True
        return False

    assert {name for name, job in jobs.items() if releases(job)} == {"publish", "homebrew"}
    for name in ("publish", "homebrew"):
        assert jobs[name]["if"] == CLIENT_RELEASE_CONDITION
        assert "build" in jobs[name]["needs"]
        assert all("if" not in step for step in jobs[name]["steps"] if releases({"steps": [step]}))
    assert "publish" in jobs["homebrew"]["needs"]

    build = jobs["build"]
    steps = {step.get("id"): step for step in build["steps"] if step.get("id")}
    line = steps["release_line"]["run"]
    assert steps["release_line"]["if"] == "github.ref_type == 'tag'"
    assert line.index('merge-base --is-ancestor "$GITHUB_SHA" FETCH_HEAD') < line.index("exit 1") < line.index(
        'echo "on_main=true" >> "$GITHUB_OUTPUT"')
    version = steps["version"]["run"]
    assert "if" not in steps["version"]
    assert version.index('!= "client-v$version"') < version.index("exit 1") < version.index(
        'echo "tag_matches=true" >> "$GITHUB_OUTPUT"')

    def gate(event: str, ref_type: str, ref_name: str, on_main: str = "true", tag_matches: str = "true"):
        context = {
            "github.event_name": event,
            "github.ref_type": ref_type,
            "github.ref_name": ref_name,
            "steps.release_line.outputs.on_main": on_main,
            "steps.version.outputs.tag_matches": tag_matches,
        }
        context["needs.build.outputs.publishable"] = str(_evaluate(build["outputs"]["publishable"], context)).lower()
        return _evaluate(jobs["publish"]["if"], context)

    assert gate("push", "tag", "client-v0.11.2")
    # A manual run never publishes, even on a client tag whose checks pass.
    assert not gate("workflow_dispatch", "tag", "client-v0.11.2")
    assert not gate("workflow_dispatch", "branch", "main", on_main="", tag_matches="")
    assert not gate("workflow_dispatch", "branch", "feature", on_main="", tag_matches="")
    # A tag whose checks did not both pass, or that is not a client tag, never publishes.
    assert not gate("push", "tag", "client-v0.11.2", on_main="")
    assert not gate("push", "tag", "client-v0.11.2", tag_matches="")
    assert not gate("push", "tag", "v2.11.2")
