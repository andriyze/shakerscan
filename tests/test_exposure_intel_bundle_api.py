"""Tests for GET /exposure/intel/status, POST /exposure/intel/install, and publish-intel-bundle.yml."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "api") not in sys.path:
    sys.path.insert(0, str(ROOT / "api"))
if str(ROOT / "scanner") not in sys.path:
    sys.path.insert(0, str(ROOT / "scanner"))

from api.exposure import services_router  # noqa: E402
from scanner.scanner_tools import device_advisories, intel_bundle  # noqa: E402


class _FakeConn:
    def __init__(self, high_water: int = 0, *, external_updates_enabled: bool = True) -> None:
        self.high_water = high_water
        self.external_updates_enabled = external_updates_enabled
        self.recorded: list[tuple[int, str | None]] = []

    async def execute(self, sql: str, *args):
        return "OK"

    async def fetchval(self, sql: str, *args):
        if "SELECT bundle_version" in sql:
            return self.high_water or None
        if "INSERT INTO intel_bundle_high_water" in sql:
            version = int(args[0])
            key_id = args[1]
            self.high_water = max(self.high_water, version)
            self.recorded.append((version, key_id))
            return self.high_water
        if "FROM app_settings" in sql or "settings" in sql.lower():
            if args and args[0] == "intel_external_bundle_updates_enabled":
                return "true" if self.external_updates_enabled else "false"
            return None
        return None

    async def fetchrow(self, sql: str, *args):
        return None

    async def fetch(self, sql: str, *args):
        return []


class _FakePool:
    def __init__(self, conn: _FakeConn) -> None:
        self.conn = conn

    def acquire(self):
        conn = self.conn

        class _Ctx:
            async def __aenter__(self):
                return conn

            async def __aexit__(self, *exc):
                return False

        return _Ctx()


def _make_signed_archive(
    private_key_raw: bytes,
    *,
    bundle_version: int,
    generated_at: str = "2099-01-01T00:00:00Z",
    corrupt_signature: bool = False,
) -> tuple[bytes, str, str]:
    public_raw = intel_bundle.public_key_for(private_key_raw)
    key_id = intel_bundle.key_id_for(public_raw)
    snapshot = {
        "schema_version": "shakerscan-device-advisories/v2",
        "generated_at": generated_at,
        "source": "test-signed-bundle",
        "advisories": [
            {
                "advisory_id": "CVE-2099-0001",
                "cve": "CVE-2099-0001",
                "product": "nginx",
                "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "severity": "critical",
                "title": "Test signed bundle CVE",
                "affected_range": {"version_end_excluding": "1.99.0"},
            }
        ],
    }
    snapshot_bytes = (json.dumps(snapshot, sort_keys=True) + "\n").encode("utf-8")
    manifest_bytes = intel_bundle.build_manifest(
        snapshot_bytes,
        key_id=key_id,
        bundle_version=bundle_version,
        generated_at=generated_at,
        record_count=1,
        source="unit-test",
    )
    signature_bytes = intel_bundle.sign_manifest(private_key_raw, manifest_bytes)
    if corrupt_signature:
        sig_raw = bytearray(base64.b64decode(signature_bytes.strip()))
        sig_raw[0] ^= 0xFF
        signature_bytes = base64.b64encode(bytes(sig_raw)) + b"\n"

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, payload in (
            (intel_bundle.MANIFEST_NAME, manifest_bytes),
            (intel_bundle.SIGNATURE_NAME, signature_bytes),
            (intel_bundle.SNAPSHOT_NAME, snapshot_bytes),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue(), key_id, base64.b64encode(public_raw).decode("ascii")


def _app(conn: _FakeConn) -> FastAPI:
    app = FastAPI()
    app.state.db_pool = _FakePool(conn)
    app.include_router(services_router.router)
    return app


@pytest.mark.asyncio
async def test_intel_status_and_install_lifecycle(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    archive_v1, key_id, pub_b64 = _make_signed_archive(priv, bundle_version=2099010101)
    archive_v2, _, _ = _make_signed_archive(priv, bundle_version=2099010201)
    bad_sig_archive, _, _ = _make_signed_archive(priv, bundle_version=2099010301, corrupt_signature=True)

    bundle_dir = tmp_path / "intel"
    monkeypatch.setenv("SHAKERSCAN_INTEL_BUNDLE_DIR", str(bundle_dir))
    monkeypatch.setenv("SHAKERSCAN_INTEL_TRUSTED_KEYS", f"{key_id}={pub_b64}")
    monkeypatch.delenv("DEVICE_INTEL_DB_PATH", raising=False)
    monkeypatch.delenv("DEVICE_INTEL_DB_SHA256", raising=False)
    monkeypatch.setattr(intel_bundle, "_PROCESS_HIGH_WATER", {})
    monkeypatch.setattr(device_advisories, "_SNAPSHOT_CACHE", {})

    conn = _FakeConn()
    app = _app(conn)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Status before install reports builtin snapshot and trusted key id
        res = await client.get("/exposure/intel/status")
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["in_force"]["source"] == "builtin"
        assert body["bundle"]["status"] == "absent"
        assert key_id in body["trusted_key_ids"]
        assert body["high_water_version"] == 0

        # 2. Empty upload refused with 422
        empty = await client.post("/exposure/intel/install", content=b"")
        assert empty.status_code == 422

        # 3. Corrupted signature refused with 422 and stable reason
        bad = await client.post("/exposure/intel/install", content=bad_sig_archive)
        assert bad.status_code == 422
        assert bad.json()["detail"]["reason"] == "bad_signature"

        # 4. Valid signed bundle v1 installs, updates DB high-water, and activates immediately
        ok1 = await client.post(
            "/exposure/intel/install",
            content=archive_v1,
            headers={"Content-Type": "application/gzip"},
        )
        assert ok1.status_code == 200, ok1.text
        installed1 = ok1.json()
        assert installed1["status"] == "installed"
        assert installed1["bundle_version"] == 2099010101
        assert installed1["key_id"] == key_id
        assert installed1["record_count"] == 1
        assert conn.high_water == 2099010101

        # 5. Status now reflects external_bundle in force without restart
        st_after = await client.get("/exposure/intel/status")
        assert st_after.status_code == 200
        after_body = st_after.json()
        assert after_body["in_force"]["source"] == "external_bundle"
        assert after_body["in_force"]["record_count"] == 1
        assert after_body["bundle"]["status"] == "verified"
        assert after_body["high_water_version"] == 2099010101

        # 6. Upgrade to v2 succeeds and records replaced_version
        ok2 = await client.post("/exposure/intel/install", content=archive_v2)
        assert ok2.status_code == 200, ok2.text
        assert ok2.json()["replaced_version"] == 2099010101
        assert conn.high_water == 2099010201

        # 7. Rollback to v1 is refused with version_rollback
        rollback = await client.post("/exposure/intel/install", content=archive_v1)
        assert rollback.status_code == 422
        assert rollback.json()["detail"]["reason"] == "version_rollback"


@pytest.mark.asyncio
async def test_intel_install_rejects_oversized_upload(monkeypatch):
    monkeypatch.setattr(services_router, "MAX_INTEL_BUNDLE_UPLOAD_BYTES", 64)
    app = _app(_FakeConn())
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/exposure/intel/install", content=b"x" * 128)
        assert res.status_code == 413


@pytest.mark.asyncio
async def test_intel_install_offloads_snapshot_reload_off_event_loop(tmp_path, monkeypatch):
    import threading
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    archive, key_id, pub_b64 = _make_signed_archive(priv, bundle_version=2099020101)
    monkeypatch.setenv("SHAKERSCAN_INTEL_BUNDLE_DIR", str(tmp_path / "intel"))
    monkeypatch.setenv("SHAKERSCAN_INTEL_TRUSTED_KEYS", f"{key_id}={pub_b64}")
    monkeypatch.delenv("DEVICE_INTEL_DB_PATH", raising=False)
    monkeypatch.delenv("DEVICE_INTEL_DB_SHA256", raising=False)
    monkeypatch.setattr(intel_bundle, "_PROCESS_HIGH_WATER", {})
    monkeypatch.setattr(device_advisories, "_SNAPSHOT_CACHE", {})

    loop_thread = threading.get_ident()
    reload_threads: list[int] = []
    warm_calls: list[tuple] = []
    real_load = services_router.load_service_intelligence

    def tracked_load():
        reload_threads.append(threading.get_ident())
        return real_load()

    def tracked_warm(pool, snapshot=None, matcher=None):
        warm_calls.append((pool, snapshot, matcher))
        return None

    monkeypatch.setattr(services_router, "load_service_intelligence", tracked_load)
    monkeypatch.setattr(services_router, "warm_rank", tracked_warm)

    app = _app(_FakeConn())
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.post("/exposure/intel/install", content=archive)
        assert res.status_code == 200, res.text

    assert reload_threads and reload_threads[0] != loop_thread
    assert len(warm_calls) == 1
    assert warm_calls[0][1] is not None and warm_calls[0][2] is not None


class _TransactionalConn(_FakeConn):
    """Records the install's statements and transaction boundaries in order."""

    def __init__(self) -> None:
        super().__init__()
        self.events: list[str] = []

    def transaction(self):
        events = self.events

        class _Tx:
            async def __aenter__(self):
                events.append("begin")

            async def __aexit__(self, exc_type, *exc):
                events.append("rollback" if exc_type else "commit")
                return False

        return _Tx()

    async def execute(self, sql: str, *args):
        if "pg_advisory_xact_lock" in sql:
            self.events.append(f"lock {args[0]}")
        elif "intel_bundle_high_water" in sql:
            self.events.append("schema")
        return "OK"

    async def fetchval(self, sql: str, *args):
        if "SELECT bundle_version" in sql:
            self.events.append("read floor")
        elif "INSERT INTO intel_bundle_high_water" in sql:
            self.events.append(f"record {args[0]}")
        return await super().fetchval(sql, *args)


@pytest.mark.asyncio
@pytest.mark.parametrize("refused", [False, True])
async def test_intel_install_holds_one_lock_from_floor_read_to_high_water_record(monkeypatch, refused):
    """Two uploads must not both pass the rollback check against the same floor: the install runs in
    one transaction under a cluster-wide advisory lock taken before the floor is read and released
    only after the new high-water is recorded (or the refusal rolled back)."""
    conn = _TransactionalConn()
    conn.high_water = 7
    _, router_bundle = services_router._intel_bundle_modules()  # the module object the route uses

    def install_bundle(path, *, floor):
        conn.events.append(f"install floor={floor}")
        if refused:
            raise router_bundle.BundleError("version_rollback")
        return {"bundle_version": 8, "key_id": "k1", "record_count": 1}

    monkeypatch.setattr(router_bundle, "install_bundle", install_bundle)
    monkeypatch.setattr(services_router.service_intel, "invalidate_service_intelligence_cache", lambda: None)
    async with AsyncClient(transport=ASGITransport(app=_app(conn)), base_url="http://test") as client:
        res = await client.post("/exposure/intel/install", content=b"signed bundle bytes")
    assert conn.events[:5] == [
        "begin", f"lock {services_router.INTEL_INSTALL_LOCK}", "schema", "read floor", "install floor=7"]
    if refused:
        assert res.status_code == 422 and res.json()["detail"]["reason"] == "version_rollback"
        assert conn.events[5:] == ["rollback"]
    else:
        assert res.status_code == 200, res.text
        assert conn.events[5:] == ["record 8", "commit"]


@pytest.mark.asyncio
async def test_intel_install_and_sync_fail_closed_by_default_until_explicitly_enabled(monkeypatch):
    """Both manual uploads and GitHub Releases sync are OFF by default (403, zero outbound HTTP)."""
    conn = _FakeConn(external_updates_enabled=False)
    download_called = False

    async def fail_if_called(_dest_path: str) -> int:
        nonlocal download_called
        download_called = True
        return 0

    monkeypatch.setattr(services_router, "_download_official_intel_bundle", fail_if_called)
    async with AsyncClient(transport=ASGITransport(app=_app(conn)), base_url="http://test") as client:
        st = await client.get("/exposure/intel/status")
        assert st.status_code == 200
        assert st.json()["sources"] == {
            "curated_briefings": False,
            "vendor_declared_ranges": False,
            "external_bundle_updates": False,
        }

        res_install = await client.post("/exposure/intel/install", content=b"signed-bytes")
        assert res_install.status_code == 403
        assert res_install.json()["detail"]["error"] == "external_intel_updates_disabled"

        res_sync = await client.post("/exposure/intel/sync")
        assert res_sync.status_code == 403
        assert res_sync.json()["detail"]["error"] == "external_intel_updates_disabled"
    assert download_called is False


@pytest.mark.asyncio
async def test_intel_sync_downloads_verifies_activates_and_rejects_disallowed_redirects(monkeypatch):
    conn = _TransactionalConn()
    conn.high_water = 9
    _, router_bundle = services_router._intel_bundle_modules()

    async def fake_download(dest_path: str) -> int:
        with open(dest_path, "wb") as handle:
            handle.write(b"signed-archive-bytes")
        return 20

    monkeypatch.setattr(services_router, "_download_official_intel_bundle", fake_download)
    monkeypatch.setattr(
        router_bundle, "install_bundle",
        lambda path, *, floor: {"bundle_version": 10, "key_id": "3c9089636c61e88c", "record_count": 23198},
    )
    monkeypatch.setattr(services_router.service_intel, "invalidate_service_intelligence_cache", lambda: None)
    async with AsyncClient(transport=ASGITransport(app=_app(conn)), base_url="http://test") as client:
        ok = await client.post("/exposure/intel/sync")
    assert ok.status_code == 200, ok.text
    assert ok.json()["bundle_version"] == 10
    assert ok.json()["status"] == "installed"
    assert "record 10" in conn.events

    # Redirect validation refuses non-HTTPS or non-GitHub hosts fail-closed.
    assert services_router._validate_official_sync_url(services_router.OFFICIAL_INTEL_BUNDLE_URL).startswith("https://")
    for bad_url in (
        "http://github.com/andriyze/shakerscan/releases/download/intel-latest/shakerscan-intel-latest.tar.gz",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.example/shakerscan-intel-latest.tar.gz",
    ):
        with pytest.raises(services_router.HTTPException) as refused:
            services_router._validate_official_sync_url(bad_url)
        assert refused.value.status_code == 502


@pytest.mark.asyncio
async def test_intel_sync_gives_up_on_a_download_that_outlasts_its_total_deadline(monkeypatch):
    """The per-read timeout restarts on every chunk; only a total deadline bounds a slow sender."""
    import asyncio

    conn = _TransactionalConn()
    _, router_bundle = services_router._intel_bundle_modules()

    async def slow_download(dest_path: str) -> int:
        await asyncio.sleep(30)
        return 1

    def never(path, *, floor):
        raise AssertionError("an unfinished download must not be installed")

    monkeypatch.setattr(services_router, "_download_official_intel_bundle", slow_download)
    monkeypatch.setattr(services_router, "_INTEL_SYNC_TOTAL_SECONDS", 0.05)
    monkeypatch.setattr(router_bundle, "install_bundle", never)
    async with AsyncClient(transport=ASGITransport(app=_app(conn)), base_url="http://test") as client:
        res = await client.post("/exposure/intel/sync")
    assert res.status_code == 502, res.text
    assert res.json()["detail"]["error"] == "intel_bundle_sync_failed"
    assert conn.events == []


@pytest.mark.asyncio
async def test_intel_sync_download_never_requests_a_redirect_target_outside_github(monkeypatch, tmp_path):
    import httpx

    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if request.url.host == "github.com":
            return httpx.Response(302, headers={"location": "https://evil.example/bundle.tar.gz"})
        return httpx.Response(200, content=b"attacker bytes")

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        services_router.httpx, "AsyncClient",
        lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs),
    )
    dest = tmp_path / "bundle.tar.gz"
    with pytest.raises(services_router.HTTPException) as refused:
        await services_router._download_official_intel_bundle(str(dest))
    assert refused.value.status_code == 502
    assert refused.value.detail["error"] == "intel_bundle_sync_refused"
    assert requested == [services_router.OFFICIAL_INTEL_BUNDLE_URL]
    assert not dest.exists()


def test_publish_intel_bundle_workflow_is_valid_and_pinned():
    path = ROOT / ".github" / "workflows" / "publish-intel-bundle.yml"
    raw = path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    assert doc["name"] == "Publish signed intelligence bundle"
    assert "schedule" in doc[True] and "workflow_dispatch" in doc[True]
    assert "scripts/generate_device_advisories.py" in raw
    assert "scripts/intel_bundle.py build" in raw
    assert "scripts/intel_bundle.py verify" in raw
    assert "INTEL_BUNDLE_SIGNING_KEY" in raw
    # Every GitHub Action must be pinned to a full 40-char SHA.
    for job in doc["jobs"].values():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses:
                _, _, ref = uses.partition("@")
                assert len(ref) == 40 and all(c in "0123456789abcdef" for c in ref), uses


def test_publisher_dry_run_verifies_an_archive_without_exporting_it(tmp_path):
    path = ROOT / ".github" / "workflows" / "publish-intel-bundle.yml"
    steps = yaml.safe_load(path.read_text())["jobs"]["build"]["steps"]
    signing = next(step for step in steps if step.get("name") == "Sign and verify intelligence bundle")
    output = tmp_path / "release"
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", signing["run"]],
        cwd=ROOT,
        env={
            **os.environ,
            "PATH": f"{Path(sys.executable).parent}:{os.environ['PATH']}",
            "INTEL_BUNDLE_SIGNING_KEY": "",
            "TRUSTED_KEY": "",
            "BUNDLE_VERSION": "2026120801",
            "PUBLISH_REQUESTED": "false",
            "GITHUB_SHA": "test",
            "SNAPSHOT": str(ROOT / "scanner/data/device_advisories.json"),
            "TMPDIR": str(tmp_path),
            "OUTPUT_DIR": str(output),
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert '"status": "verified"' in result.stdout
    assert not list(tmp_path.iterdir())


def test_publisher_signs_only_on_main_in_the_protected_environment():
    path = ROOT / ".github" / "workflows" / "publish-intel-bundle.yml"
    raw = path.read_text(encoding="utf-8")
    jobs = yaml.safe_load(raw)["jobs"]
    # The build job runs from any ref; it reads no secret and signs only with a throwaway key.
    assert "secrets." not in yaml.safe_dump(jobs["build"])
    publish = jobs["publish"]
    assert publish["environment"] == "intel-publish"
    assert "github.ref == 'refs/heads/main'" in publish["if"]
    assert publish["needs"] == "build"
    release = next(step for step in publish["steps"] if step.get("name") == "Publish signed bundle to GitHub Releases")
    # The versioned release is only ever created, never re-uploaded over.
    versioned = release["run"].split("intel-latest is a moving pointer")[0]
    assert "--clobber" not in versioned and 'gh release create "$TAG"' in versioned


def _resolve_version(tmp_path, published, input_version="", latest="absent"):
    path = ROOT / ".github" / "workflows" / "publish-intel-bundle.yml"
    steps = yaml.safe_load(path.read_text())["jobs"]["publish"]["steps"]
    resolve = next(step for step in steps if step.get("name") == "Resolve the next immutable bundle version")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake_gh = bin_dir / "gh"
    # Stand in for GitHub's versioned refs, latest release metadata, and download.
    fake_gh.write_text(
        "#!/bin/sh\n"
        'if [ "$1 $2" = "api --paginate" ]; then printf "%s\\n" $FAKE_TAGS; exit 0; fi\n'
        'if [ "$1" = api ]; then\n'
        '  case "$FAKE_LATEST" in missing) echo false;; failed-download) echo true;; *) exit 2;; esac\n'
        '  exit 0\n'
        'fi\n'
        'if [ "$1 $2" = "release view" ]; then\n'
        '  if [ "$3" = intel-latest ] && [ "$FAKE_LATEST" != absent ]; then exit 0; fi\n'
        '  for tag in $FAKE_TAGS; do [ "$3" = "intel-$tag" ] && exit 0; done; exit 1\n'
        "fi\n"
        'if [ "$1 $2" = "release download" ]; then echo "download failed" >&2; exit 1; fi\n'
        "exit 2\n",
        encoding="utf-8",
    )
    fake_gh.chmod(0o755)
    output = tmp_path / "output"
    output.write_text("", encoding="utf-8")
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", resolve["run"]],
        cwd=ROOT,
        env={
            **os.environ,
            "PATH": f"{bin_dir}:{Path(sys.executable).parent}:{os.environ['PATH']}",
            "FAKE_TAGS": " ".join(published),
            "FAKE_LATEST": latest,
            "INPUT_VERSION": input_version,
            "HAS_SIGNING_KEY": "true",
            "TRUSTED_KEY": "0123456789abcdef=unused",
            "GITHUB_REPOSITORY": "example/repo",
            "GITHUB_OUTPUT": str(output),
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result, output.read_text(encoding="utf-8")


def test_publisher_takes_the_next_free_serial_and_never_reuses_a_version(tmp_path):
    today = subprocess.check_output(["date", "-u", "+%Y%m%d"], text=True).strip()
    result, output = _resolve_version(tmp_path, [f"{today}01", f"{today}02"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.strip() == f"bundle_version={today}03"

    result, output = _resolve_version(tmp_path, [], "")
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.strip() == f"bundle_version={today}01"

    result, output = _resolve_version(tmp_path, [f"{today}01", f"{today}02"], f"{today}02")
    assert result.returncode == 1 and "immutable" in result.stderr
    assert output == ""

    result, output = _resolve_version(tmp_path, [f"{today}05"], f"{today}04")
    assert result.returncode == 1 and "not higher" in result.stderr
    assert output == ""


def test_publisher_recovers_an_incomplete_latest_upload_without_downgrading(tmp_path):
    result, output = _resolve_version(tmp_path, ["2026120802"], "2026120803", latest="missing")
    assert result.returncode == 0, result.stderr
    assert output.strip() == "bundle_version=2026120803"
    assert "repairing it above versioned tag intel-2026120802" in result.stdout

    for tags, version, latest, error in [
        (["2026120802"], "2026120801", "missing", "not higher"),
        ([], "2026120803", "missing", "Cannot establish"),
        (["2026120802"], "2026120803", "failed-download", "download failed"),
        (["2026120802"], "2026120803", "failed-metadata", ""),
    ]:
        result, output = _resolve_version(tmp_path, tags, version, latest=latest)
        assert result.returncode != 0 and error in result.stderr
        assert output == ""


@pytest.mark.asyncio
async def test_unavailable_source_settings_are_explicit():
    class Unavailable(_FakeConn):
        async def fetchval(self, sql, *args):
            if 'FROM app_settings' in sql:
                raise RuntimeError('unavailable')
            return await super().fetchval(sql, *args)

    async with AsyncClient(transport=ASGITransport(app=_app(Unavailable())), base_url="http://test") as client:
        res = await client.get("/exposure/intel/status")
        assert res.status_code == 200
        assert res.json()['sources_status'] == 'unavailable'
        assert not any(res.json()['sources'].values())
