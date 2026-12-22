"""Exercise reload against a temporary API image layout, without starting services."""
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def app(tmp_path):
    root = tmp_path / "app"
    api = root / "_src" / "api"
    scanner = root / "_src" / "scanner"
    for path in (api, scanner, root):
        path.mkdir(parents=True, exist_ok=True)
    for path in (api, root):
        (path / "api.py").write_text("current")
        (path / "targets").mkdir()
        (path / "targets" / "routes.py").write_text("current")
    for path in (scanner, root):
        (path / "findings.py").write_text("scanner")
        (path / "scanner_tools" / "nested").mkdir(parents=True)
        (path / "scanner_tools" / "nested" / "shared.py").write_text("current")
    (scanner / "api.py").write_text("overridden by api")
    return root


def reload_api(app, mode="running"):
    script = (ROOT / "scanner.sh").read_text()
    reload = script[script.index("reload_services() {"):script.index("show_status() {")]
    # Route the real docker exec payload to local Python, remapping its container paths.
    harness = r"""
set -e
USE_PREBUILT=0
running_scan_worker_containers() { :; }
running_device_worker_count() { echo 0; }
running_compose_service_count() { echo 0; }
compose() {
    if [[ $1 == ps && $MODE != stopped ]]; then echo api-id; fi
}
docker() {
    [[ $1 == exec && $MODE != failed ]] || return 1
    shift
    if [[ $1 == -i ]]; then shift; fi
    [[ $1 == api-id && $2 == python3 ]] || return 1
    shift 2
    "$PYTHON" "${@//\/app/$APP}"
}
"""
    result = subprocess.run(
        ["bash", "-c", harness + reload + "\nreload_services"],
        env={"SCRIPT_DIR": str(ROOT), "MODE": mode, "APP": str(app), "PYTHON": sys.executable},
        capture_output=True, text=True, timeout=10,
    )
    return result.returncode, result.stdout + result.stderr


def test_reload_confirms_matching_sources(app):
    code, output = reload_api(app)
    assert code == 0 and "container source matches host" in output, output


@pytest.mark.parametrize("mode", ["stopped", "failed", "missing", "empty", "missing_tools"])
def test_reload_never_claims_parity_when_unchecked(app, mode):
    if mode == "missing_tools":
        (app / "_src/scanner/scanner_tools").rename(app.parent / "unmounted")
    if mode in ("missing", "empty"):
        api = app / "_src" / "api"
        api.rename(app.parent / "unmounted")
        if mode == "empty":
            api.mkdir()
    code, output = reload_api(app, mode)
    assert code != 0 and "could not verify API" in output, output
    assert "container source matches host" not in output


@pytest.mark.parametrize("change", ["deleted.py", "targets/old.py", "new.py", "targets/routes.py"])
def test_reload_reports_api_drift_in_both_directions(app, change):
    if change == "new.py":
        (app / "_src" / "api" / change).touch()
    else:
        (app / change).write_text("stale")
    _, output = reload_api(app)
    assert change in output and "./scanner.sh rebuild scanner" in output, output
    assert "baked /app" in output and "non-root" not in output
    assert "container source matches host" not in output


@pytest.mark.parametrize("change", ["added.py", "removed.py", "shared.py"])
def test_reload_reports_scanner_tools_drift(app, change):
    relative = Path("scanner_tools/nested") / change
    base = app if change == "removed.py" else app / "_src/scanner"
    (base / relative).write_text("changed")
    _, output = reload_api(app)
    assert str(relative) in output and "./scanner.sh rebuild scanner" in output, output
    assert "container source matches host" not in output
