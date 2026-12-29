"""Exercise the real build guard against isolated package and filesystem fixtures."""
from pathlib import Path
import shutil
import subprocess

import pytest

from scripts.verify_worker_image import check_packages, check_saved_services


@pytest.fixture
def image(tmp_path, monkeypatch):
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "find").symlink_to(shutil.which("find"))
    (tools / "naabu").touch(mode=0o755)
    query = tools / "dpkg-query"
    query.write_text('#!/bin/sh\nprintf "%s\\n" "$PACKAGES"\n')
    query.chmod(0o755)
    monkeypatch.setenv("PATH", str(tools))
    monkeypatch.setenv("PACKAGES", "openssl")
    return tmp_path


def test_clean_worker_rejects_package_files_and_missing_shared_tools(image, monkeypatch):
    check_packages("absent", root=image)
    monkeypatch.setenv("PACKAGES", "openssl\nnmap-common")
    with pytest.raises(RuntimeError, match="nmap-common"):
        check_packages("absent", root=image)
    monkeypatch.setenv("PACKAGES", "openssl")
    for name in ("bin/nmap", "nmap-service-probes", "nmap-os-db", "orphan.nse", "nse_main.lua"):
        path = image / name
        path.touch(mode=0o755)
        with pytest.raises(RuntimeError, match="Unexpected Nmap"):
            check_packages("absent", root=image)
        path.unlink()
    (image / "bin/dpkg-query").write_text("#!/bin/sh\nexit 2\n")
    with pytest.raises(subprocess.CalledProcessError):
        check_packages("absent", root=image)
    (image / "bin/naabu").unlink()
    with pytest.raises(RuntimeError, match="Naabu"):
        check_packages("absent", root=image)


def test_full_worker_requires_binary_probes_and_scripts(image, monkeypatch):
    monkeypatch.setenv("PACKAGES", "nmap\nnmap-common")
    with pytest.raises(RuntimeError, match="missing Nmap"):
        check_packages("present", root=image)
    (image / "bin/nmap").touch(mode=0o755)
    data = image / "usr/share/nmap"
    (data / "scripts").mkdir(parents=True)
    (data / "nmap-service-probes").touch()
    with pytest.raises(RuntimeError, match="NSE"):
        check_packages("present", root=image)
    (data / "scripts/example.nse").touch()
    check_packages("present", root=image)


def test_worker_replays_saved_service_claims_without_binaries(monkeypatch):
    root = Path(__file__).resolve().parents[1]
    for folder in ("api", "scanner"):
        monkeypatch.syspath_prepend(str(root / folder))
    monkeypatch.setenv("PATH", "")
    check_saved_services()
