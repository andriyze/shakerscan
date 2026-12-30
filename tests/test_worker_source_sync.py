"""Exercise the worker's development source sync without starting any services."""
from pathlib import Path
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("full_worker", [False, True])
def test_source_sync_respects_baked_capability_assets(tmp_path, full_worker):
    script = (ROOT / "scanner/entrypoint.sh").read_text()
    sync = script[script.index("sync_dev_sources() {"):script.index("\n# Execute command passed")]
    # Run only the copy routine, remapping the image root to the fixture.
    sync = sync.replace("/app/", "./app/")
    app = tmp_path / "app"
    baked = app / "capabilities"
    baked.mkdir(parents=True)
    if full_worker:
        (baked / "nse_http.nse").write_text("baked")
    source = app / "_src/api/capabilities"
    source.mkdir(parents=True)
    (source / "__init__.py").touch()
    (source / "nse_http.nse").write_text("updated")
    (source / "another.nse").write_text("extra")
    other = app / "_src/api/other"
    other.mkdir()
    (other / "__init__.py").touch()
    (other / "data.json").write_text("{}")

    for revision in ("first", "second"):
        (source / "module.py").write_text(revision)
        subprocess.run(["bash", "-ec", sync], cwd=tmp_path, check=True, timeout=10)
        assert (baked / "module.py").read_text() == revision
        assert (app / "other/data.json").read_text() == "{}"
        assert (source / "nse_http.nse").read_text() == "updated"
        if full_worker:
            assert (baked / "nse_http.nse").read_text() == "updated"
            assert (baked / "another.nse").read_text() == "extra"
        else:
            assert not list(baked.glob("*.nse"))
