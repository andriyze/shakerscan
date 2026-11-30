from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_guest_init_mounts_are_idempotent_and_verified() -> None:
    script = (ROOT / "runner" / "guest" / "guest-init").read_text()

    assert "ensure_mounted /proc proc proc" in script
    assert "ensure_mounted /sys sysfs sysfs" in script
    assert "ensure_mounted /dev devtmpfs devtmpfs" in script
    assert 'findmnt -rn -T "$target" -o FSTYPE | grep -qx "$filesystem"' in script
    assert "mount -t devtmpfs devtmpfs /dev" not in script
    assert "mount -t tmpfs -o size=256m,nosuid,nodev,noexec tmpfs /tmp" in script
    assert "chmod 1777 /tmp" in script
    assert "mkdir -p /tmp/modelrunner/huggingface/modules" in script
    assert "chown -R 65532:65532 /tmp/modelrunner" in script
    assert "export HOME=/tmp/modelrunner" in script
    assert "export HF_MODULES_CACHE=/tmp/modelrunner/huggingface/modules" in script
    assert "export HF_HUB_OFFLINE=1" in script
    assert "export TRANSFORMERS_OFFLINE=1" in script
    assert 'phases="import tokenizer model_load warmup inference"' in script
    assert 'phases="import deserialize_convert tensor_equivalence embedding_equivalence"' in script
    assert "mount -o nosuid,nodev,noexec /dev/vdc /output" in script
    assert "mkdir -p /output/traces /output/state /output/work" in script
    assert "chmod 0700 /output/traces /output/state /output/work" in script
    assert "clone3" in script
    assert "execveat" in script
    assert "openat2" in script
    assert "--no-new-privs" in script
    assert "chown -R 0:0 /output/work/converted" in script
    assert "chmod -R a-w /output/work/converted" in script
    assert 'guest_worker.py --commit-phase "$phase" "$phase_status"' in script
    assert 'guest_worker.py --phase teardown || teardown_status=$?' in script
    assert "sync\numount /output || true\n/bin/busybox reboot -f" in script
    assert "poweroff" not in script


def test_guest_worker_commit_phase_isolates_state_and_rejects_cross_phase_forgery(tmp_path, monkeypatch) -> None:
    import importlib.util
    import json

    spec = importlib.util.spec_from_file_location("guest_worker_audit", ROOT / "runner" / "guest" / "guest_worker.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    out_dir = tmp_path / "output"
    work_dir = out_dir / "work"
    state_dir = out_dir / "state"
    work_dir.mkdir(parents=True)
    state_dir.mkdir(parents=True)
    monkeypatch.setattr(mod, "OUTPUT", out_dir)
    monkeypatch.setattr(mod, "WORK", work_dir)
    monkeypatch.setattr(mod, "STATE_DIR", state_dir)
    monkeypatch.setattr(mod, "STATE", state_dir / "state.json")

    # Untrusted model_load tries to forge earlier/later phase results and artifact hashes.
    (work_dir / "phase.model_load.json").write_text(json.dumps({
        "phases": {"import": "PASS", "model_load": "PASS", "inference": "PASS"},
        "model_class": "evil.Model",
        "target_artifact_sha256": "0" * 64,
        "embedding_output_sha256": "f" * 64,
    }))
    mod.commit_phase("model_load", 0)
    committed = json.loads((state_dir / "state.json").read_text())
    assert committed["phases"] == {"model_load": "PASS"}
    assert committed["model_class"] == "evil.Model"
    assert "target_artifact_sha256" not in committed
    assert "embedding_output_sha256" not in committed

    # Calibration inference preserves NOT_CONFIGURED even on non-zero exit code.
    (work_dir / "phase.inference.json").write_text(json.dumps({
        "phases": {"inference": "NOT_CONFIGURED"},
        "embedding_known_answers_status": "NOT_CONFIGURED",
        "embedding_output_sha256": "a" * 64,
        "embedding_shape": [2, 384],
    }))
    mod.commit_phase("inference", 1)
    committed = json.loads((state_dir / "state.json").read_text())
    assert committed["phases"]["inference"] == "NOT_CONFIGURED"
    assert committed["embedding_output_sha256"] == "a" * 64


def test_guest_selftest_cleans_container_owned_bind_mounts() -> None:
    script = (ROOT / "scripts" / "selftest-model-intake-guest.sh").read_text()

    assert "trap cleanup EXIT" in script
    assert '--entrypoint /bin/rm "$IMAGE" -rf /cleanup/input /cleanup/output' in script
    assert 'trap \'rm -rf "$TEMP_DIR"\' EXIT' not in script
    assert 'docker build --platform "$PLATFORM"' in script
    assert "docker buildx" not in script


def test_guest_rootfs_builder_needs_only_standard_docker_build() -> None:
    script = (ROOT / "scripts" / "build-model-intake-guest-rootfs.sh").read_text()

    assert 'docker build --platform "$PLATFORM"' in script
    assert "docker buildx" not in script


def test_guest_build_context_excludes_root_owned_runner_staging() -> None:
    ignored = (ROOT / ".dockerignore").read_text().splitlines()

    assert ".shakerscan-model-intake-runner-stage" in ignored
