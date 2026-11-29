"""Run the published-release check against a local tree, a fake registry and a local tag remote.

No network and no real Docker: the release assets are file:// URLs, the installer is this tree's
own, and `docker` is a fixture that serves the digests the test sets.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "public_install_smoke.sh"
VERSION = (ROOT / "VERSION").read_text().strip()
IMAGES = {
    "scanner": ("SCANNER_IMAGE", "shakerscan/shakerscan-scanner"),
    "api": ("API_IMAGE", "shakerscan/shakerscan-api"),
    "ui": ("UI_IMAGE", "shakerscan/shakerscan-ui"),
    "signer": ("SIGNER_IMAGE", "shakerscan/shakerscan-model-intake-signer"),
    "model_intake": ("MODEL_INTAKE_IMAGE", "shakerscan/shakerscan-model-intake"),
}

FAKE_DOCKER = '''
import json, os, pathlib, sys
root = pathlib.Path(os.environ["FAKE_REGISTRY_ROOT"])
state = json.loads((root / "registry.json").read_text())
args = sys.argv[1:]
if args[:3] == ["buildx", "imagetools", "inspect"] and len(args) == 4:
    if args[3] not in state:
        raise SystemExit(1)
    print("Name: " + args[3])
    print("Digest: " + state[args[3]])
elif args[:1] == ["pull"] and len(args) == 2:
    raise SystemExit(0 if args[1] in state else 1)
elif args[:2] == ["image", "inspect"]:
    reference = args[-1]
    print(reference.rsplit(":", 1)[0] + "@" + state.get("pulled:" + reference, state[reference]))
elif args[:1] == ["run"]:
    raise SystemExit(1 if os.environ.get("FAKE_IDENTITY_FAILS") == "1" else 0)
elif args[:1] == ["ps"]:
    pass
else:
    raise SystemExit("unexpected docker call: " + " ".join(args))
'''


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}).stdout.strip()


@pytest.fixture
def release(tmp_path: Path):
    remote = tmp_path / "remote"
    remote.mkdir()
    _git(remote, "init", "-q")
    _git(remote, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "release")
    source_sha = _git(remote, "rev-parse", "HEAD")
    _git(remote, "-c", "user.name=t", "-c", "user.email=t@example.test", "tag", "-a", f"v{VERSION}", "-m", "release")
    digests = {key: "sha256:" + f"{index:064x}" for index, key in enumerate(IMAGES, start=1)}
    receipt = {
        "schema_version": "shakerscan-release-candidate/v2", "version": VERSION, "candidate_sha": source_sha,
        "images": digests, "certification": {"status": "pass", "images": dict(digests)},
        "runtime_manifest_sha256": hashlib.sha256((ROOT / "install" / "MANIFEST.sha256").read_bytes()).hexdigest(),
    }
    assets = tmp_path / "assets" / f"v{VERSION}"
    assets.mkdir(parents=True)
    (assets / "release-candidate-receipt.json").write_text(json.dumps(receipt))
    lock = "".join(f"{variable}={image}@{digests[key]}\n" for key, (variable, image) in IMAGES.items())
    lock += f"RUNTIME_MANIFEST_SHA256={receipt['runtime_manifest_sha256']}\n"
    (assets / "release-image-lock.env").write_text(lock)
    state = {f"{image}:{VERSION}": digests[key] for key, (_, image) in IMAGES.items()}
    (tmp_path / "registry.json").write_text(json.dumps(state))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
    docker.chmod(0o755)
    return {"root": tmp_path, "assets": assets, "remote": remote, "source_sha": source_sha,
            "state": state, "digests": digests}


def _check(release, **env):
    receipt = release["root"] / "public-smoke-receipt.json"
    result = subprocess.run(
        ["bash", str(SCRIPT), VERSION, str(receipt)], cwd=release["root"], capture_output=True, text=True, timeout=120,
        env={**os.environ, "PATH": f"{release['root'] / 'bin'}:{os.environ['PATH']}",
             "FAKE_REGISTRY_ROOT": str(release["root"]),
             "SHAKERSCAN_PUBLIC_INSTALL_URL": f"file://{ROOT}/install/index.sh",
             "SHAKERSCAN_RAW_BASE": f"file://{ROOT}",
             "SHAKERSCAN_RELEASE_ASSET_ROOT": f"file://{release['root'] / 'assets'}",
             "SHAKERSCAN_PUBLIC_TAG_REMOTE": str(release["remote"]),
             "SHAKERSCAN_RETRY_ATTEMPTS": "1", "TMPDIR": str(release["root"]), **env},
    )
    return result, receipt


def _write_state(release):
    (release["root"] / "registry.json").write_text(json.dumps(release["state"]))


def test_a_release_that_resolves_to_its_certified_digests_passes(release):
    result, receipt = _check(release)
    assert result.returncode == 0, result.stderr
    document = json.loads(receipt.read_text())
    assert document["schema_version"] == "shakerscan-public-smoke/v3"
    assert document["version"] == VERSION and document["source_sha"] == release["source_sha"]
    assert document["scope_exclusions"] == []
    assert set(document["checks"].values()) == {"pass"}
    assert document["images"] == {key: f"{image}@{release['digests'][key]}" for key, (_, image) in IMAGES.items()}


@pytest.mark.parametrize("key", list(IMAGES))
def test_a_version_tag_that_moved_fails(release, key):
    release["state"][f"{IMAGES[key][1]}:{VERSION}"] = "sha256:" + "f" * 64
    _write_state(release)
    result, receipt = _check(release)
    assert result.returncode != 0
    assert "resolves to" in result.stderr and not receipt.exists()


def test_a_pull_that_returns_other_bytes_fails(release):
    release["state"][f"pulled:shakerscan/shakerscan-ui:{VERSION}"] = "sha256:" + "e" * 64
    _write_state(release)
    result, receipt = _check(release)
    assert result.returncode != 0
    assert "the pulled shakerscan/shakerscan-ui" in result.stderr and not receipt.exists()


def test_a_lock_that_differs_from_the_certified_receipt_fails(release):
    lock = release["assets"] / "release-image-lock.env"
    lock.write_text(lock.read_text().replace(release["digests"]["signer"], "sha256:" + "a" * 64))
    result, receipt = _check(release)
    assert result.returncode != 0
    assert "differs from the lock derived from the certified receipt" in result.stderr and not receipt.exists()


def test_an_uncertified_receipt_fails(release):
    path = release["assets"] / "release-candidate-receipt.json"
    document = json.loads(path.read_text())
    document["certification"]["status"] = "fail"
    path.write_text(json.dumps(document))
    result, receipt = _check(release)
    assert result.returncode != 0
    assert "not a certified receipt" in result.stderr and not receipt.exists()


def test_a_tag_on_another_commit_fails(release):
    remote = release["remote"]
    _git(remote, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--allow-empty", "-m", "other")
    _git(remote, "-c", "user.name=t", "-c", "user.email=t@example.test", "tag", "-f", "-a", f"v{VERSION}", "-m", "moved")
    result, receipt = _check(release)
    assert result.returncode != 0
    assert "not the certified" in result.stderr and not receipt.exists()


def test_an_image_that_reports_another_identity_fails(release):
    result, receipt = _check(release, FAKE_IDENTITY_FAILS="1")
    assert result.returncode != 0
    assert "does not report version" in result.stderr and not receipt.exists()
