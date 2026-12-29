"""Exercise the actual source installer selection and cache with an inert Docker CLI."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from api.devices.readiness import capacity_state

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "scanner.sh").read_text()
OVERLAY = "docker-compose.no-nmap.yml"


@pytest.fixture
def checkout(tmp_path):
    for path in ("docker-compose.yml", "docker-compose.release.yml", OVERLAY,
                 "scanner/Dockerfile", "scanner/Dockerfile.api", "ui/Dockerfile"):
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).touch()
    # Run the real option parser and runtime selection. Replace the end of
    # the launcher before dependency installation or any Docker operation.
    path = tmp_path / "scanner.sh"
    path.write_text(SCRIPT.split("\nload_access_env\n", 1)[0] + '''
configure_runtime_mode "$COMMAND"
printf '%s|%s|%s|%s\\n' "$USE_PREBUILT" "$SHAKERSCAN_WORKER_TARGET" "$SCANNER_LOCAL_WORKER_IMAGE" "${COMPOSE_FILE_ARGS[*]}"
docker_cli() { printf '%s\\n' "${LABEL-absent}"; }
docker() { printf '%s\\n' "$*" >>images; }
GIT_COMMIT=fixture
if local_application_images_ready; then echo reuse; else echo rebuild; fi
if [ "$COMMAND" = devices ]; then devices_cmd "${ARGS[@]}"; fi
if [ "$COMMAND" = build ]; then
    BUILD_RECEIPT_ACTIVE=1
    BUILD_RECEIPT_PHASE=complete
    docker_storage_free_kb() { echo 100000; }
    write_build_receipt completed 0
    record_runtime_mode local
fi
''')
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/upgrade_safety.sh").touch()
    return tmp_path


def launch(directory, *args, label="absent", ok=True):
    result = subprocess.run(["bash", "scanner.sh", *args], cwd=directory, timeout=10,
                            capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "COMPOSE_PROJECT_NAME": "fixture", "LABEL": label})
    assert (result.returncode == 0) == ok, (result.stdout, result.stderr)
    return result.stdout if ok else result.stderr


def test_selection_persists_and_does_not_reuse_the_opposite_build(checkout):
    clean = "0|worker-no-nmap|fixture-worker:no-nmap|-f docker-compose.yml -f " + OVERLAY
    full = "0|worker|fixture-worker:local|-f docker-compose.yml"
    assert full in launch(checkout, "build")
    assert "reuse" in launch(checkout, "start")
    first = launch(checkout, "start", "--local", "--without-nmap")
    assert clean in first and "rebuild" in first
    assert clean in launch(checkout, "build", "--without-nmap")
    for action in ("start", "restart", "rebuild"):
        output = launch(checkout, action)
        assert clean in output and "reuse" in output
    assert "fixture-api:no-nmap" in (checkout / "images").read_text()
    for label in ("present", "", "unknown"):
        assert "rebuild" in launch(checkout, "start", label=label)
    assert "full worker" in launch(checkout, "devices", "start", ok=False)
    assert "Published images" in launch(checkout, "start", "--prebuilt", ok=False)
    restore = launch(checkout, "build", "--with-nmap")
    assert full in restore and "rebuild" in restore
    assert full in launch(checkout, "restart")


def test_incompatible_or_unavailable_modes_fail_before_docker(checkout):
    for args in (("start", "--without-nmap", "--prebuilt"),
                 ("start", "--without-nmap", "--with-nmap"),
                 ("rebuild", "ui", "--without-nmap")):
        launch(checkout, *args, ok=False)
    (checkout / OVERLAY).unlink()
    assert "source checkout" in launch(checkout, "start", "--local", "--without-nmap", ok=False)
    assert not (checkout / "images").exists()
    assert not (checkout / ".shakerscan-local-build").exists()


def test_compose_uses_one_worker_for_all_roles_and_the_api_build(tmp_path):
    services = yaml.safe_load((ROOT / OVERLAY).read_text())["services"]
    worker = services["worker"]["image"]
    for role in ("worker", "fleet-edge", "gungnir-worker", "agent-tool-worker", "device-worker"):
        assert services[role]["image"] == worker
        if "build" in services[role]:
            assert services[role]["build"]["target"] == "worker-no-nmap"
    assert services["api"]["build"]["args"]["SCANNER_RUNTIME_IMAGE"] == worker
    assert "SHAKERSCAN_WORKER_TARGET=worker-no-nmap" in services["api"]["environment"]
    # On Docker hosts also check the final Compose merge without starting anything.
    if shutil.which("docker") and subprocess.run(["docker", "compose", "version"], capture_output=True).returncode == 0:
        empty = tmp_path / "empty.env"
        empty.touch()
        result = subprocess.run(
            ["docker", "compose", "--env-file", str(empty), "-f", "docker-compose.yml",
             "-f", OVERLAY, "--profile", "*", "config", "--format", "json"], cwd=ROOT,
            capture_output=True, text=True, timeout=20,
            env={**os.environ, "COMPOSE_PROJECT_NAME": "fixture", "REDIS_PASSWORD": "fixture",
                 "POSTGRES_PASSWORD": "fixture"},
        )
        assert result.returncode == 0, result.stderr
        actual = json.loads(result.stdout)["services"]
        assert actual["worker"]["build"]["target"] == "worker-no-nmap"
        assert actual["api"]["build"]["args"]["SCANNER_RUNTIME_IMAGE"] == "fixture-worker:no-nmap"
        assert actual["api"]["environment"]["SHAKERSCAN_WORKER_TARGET"] == "worker-no-nmap"


def test_clean_readiness_cannot_claim_a_stale_full_worker(monkeypatch):
    monkeypatch.setenv("SHAKERSCAN_WORKER_TARGET", "worker-no-nmap")
    state = capacity_state(enabled=True, configured=True, reports=[], capable_count=1)
    assert state["status"] == "disabled" and state["reason"] == "worker_without_nmap"
    assert "--with-nmap" in state["remedy"]
