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
    # Root never chowns or chmods the untrusted tree recursively (that follows its links); the
    # converted model is sealed by commit_phase through O_NOFOLLOW descriptors instead.
    assert "chown -R" not in script.replace("chown -R 65532:65532 /tmp/modelrunner", "")
    assert "chmod -R" not in script
    assert "mkdir -p /output/traces /output/state /output/work /output/sealed" in script
    assert "chown 0:0 /output/sealed\nchmod 0755 /output/sealed" in script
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


def _guest_worker(tmp_path, monkeypatch):
    import importlib.util
    import os

    spec = importlib.util.spec_from_file_location("guest_worker_seal", ROOT / "runner" / "guest" / "guest_worker.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out_dir = tmp_path / "output"
    for name in ("work", "state", "sealed"):
        (out_dir / name).mkdir(parents=True)
    (out_dir / "sealed").chmod(0o755)  # guest-init creates it root-owned 0755
    (tmp_path / "input" / "model").mkdir(parents=True)
    (tmp_path / "input" / "model" / "pytorch_model.bin").write_bytes(b"source weights")
    monkeypatch.setattr(mod, "INPUT", tmp_path / "input")
    monkeypatch.setattr(mod, "OUTPUT", out_dir)
    monkeypatch.setattr(mod, "WORK", out_dir / "work")
    monkeypatch.setattr(mod, "STATE_DIR", out_dir / "state")
    monkeypatch.setattr(mod, "STATE", out_dir / "state" / "state.json")
    monkeypatch.setattr(mod, "SEALED", out_dir / "sealed")
    monkeypatch.setattr(mod, "CONVERTED", out_dir / "sealed" / "converted")
    # The test cannot chown to root; the seal targets the test's own ids instead.
    monkeypatch.setattr(mod, "SEALED_UID", os.getuid())
    monkeypatch.setattr(mod, "SEALED_GID", os.getgid())
    return mod, out_dir


def _convert_output(work, *, forged_digest="0" * 64):
    import json

    converted = work / "converted"
    (converted / "nested").mkdir(parents=True)
    (converted / "model.safetensors").write_bytes(b"converted weights")
    (converted / "nested" / "config.json").write_text("{}")
    (work / "phase.deserialize_convert.json").write_text(json.dumps({
        "phases": {"deserialize_convert": "PASS"},
        "source_artifact_sha256": forged_digest, "target_artifact_sha256": forged_digest,
        "tensor_count": 3,
    }))
    return converted


def test_commit_seals_the_converted_model_outside_the_untrusted_work_dir(tmp_path, monkeypatch) -> None:
    import hashlib
    import json
    import stat

    mod, out_dir = _guest_worker(tmp_path, monkeypatch)
    _convert_output(out_dir / "work")
    mod.commit_phase("deserialize_convert", 0)
    state = json.loads((out_dir / "state" / "state.json").read_text())
    assert state["phases"]["deserialize_convert"] == "PASS"
    assert state["target_artifact_sha256"] == hashlib.sha256(b"converted weights").hexdigest()
    assert state["source_artifact_sha256"] == hashlib.sha256(b"source weights").hexdigest()
    # The tree left the uid-65532-writable work dir, so a later phase cannot swap it.
    assert not (out_dir / "work" / "converted").exists()
    sealed = out_dir / "sealed" / "converted"
    assert (sealed / "model.safetensors").read_bytes() == b"converted weights"
    assert stat.S_IMODE((sealed / "model.safetensors").stat().st_mode) == 0o444
    assert stat.S_IMODE((sealed / "nested").stat().st_mode) == 0o555
    assert stat.S_IMODE(sealed.stat().st_mode) == 0o555
    source = (ROOT / "runner" / "guest" / "guest_worker.py").read_text()
    assert 'load_file(CONVERTED / "model.safetensors"' in source
    assert "_mean_embeddings(CONVERTED," in source
    assert 'WORK / "converted" / "model.safetensors"' not in source
    for path in (sealed / "model.safetensors", sealed / "nested"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    sealed.chmod(0o755)


def test_commit_refuses_a_converted_tree_holding_links(tmp_path, monkeypatch) -> None:
    import json
    import os

    for kind in ("symlink", "hardlink", "symlinked_root"):
        case = tmp_path / kind
        case.mkdir()
        mod, out_dir = _guest_worker(case, monkeypatch)
        converted = _convert_output(out_dir / "work")
        victim = case / "victim.txt"
        victim.write_text("root-owned file elsewhere")
        victim.chmod(0o644)
        if kind == "symlink":
            (converted / "nested" / "escape").symlink_to(victim)
        elif kind == "hardlink":
            os.link(victim, converted / "nested" / "escape")
        else:
            real = out_dir / "work" / "elsewhere"
            converted.rename(real)
            converted.symlink_to(real, target_is_directory=True)
        mod.commit_phase("deserialize_convert", 0)
        state = json.loads((out_dir / "state" / "state.json").read_text())
        assert state["phases"]["deserialize_convert"] == "FAIL", kind
        # Neither root digests nor the untrusted ones survive a refused seal.
        assert "target_artifact_sha256" not in state, kind
        assert "source_artifact_sha256" not in state, kind
        assert oct(victim.stat().st_mode & 0o777) == oct(0o644), kind


def test_commit_reads_phase_output_without_following_links(tmp_path, monkeypatch) -> None:
    import json

    mod, out_dir = _guest_worker(tmp_path, monkeypatch)
    elsewhere = tmp_path / "planted.json"
    elsewhere.write_text(json.dumps({"phases": {"model_load": "PASS"}, "model_class": "evil.Model"}))
    (out_dir / "work" / "phase.model_load.json").symlink_to(elsewhere)
    mod.commit_phase("model_load", 0)
    state = json.loads((out_dir / "state" / "state.json").read_text())
    assert state["phases"]["model_load"] == "FAIL"
    assert "model_class" not in state

    (out_dir / "work" / "phase.tokenizer.json").write_text(
        json.dumps({"phases": {"tokenizer": "PASS"}, "pad": "x" * (2 * 1024 * 1024)}))
    mod.commit_phase("tokenizer", 0)
    assert json.loads((out_dir / "state" / "state.json").read_text())["phases"]["tokenizer"] == "FAIL"


def _guest_init() -> str:
    return (ROOT / "runner" / "guest" / "guest-init").read_text()


def test_every_phase_kills_untrusted_processes_before_root_commits() -> None:
    script = _guest_init()
    loop = script[script.index("for phase in $phases; do"):script.index("teardown_status=0")]
    run = loop.index('guest_worker.py --phase "$phase"')
    stop = loop.index("if ! stop_untrusted; then")
    commit = loop.index('guest_worker.py --commit-phase "$phase"')
    assert run < stop < commit
    assert "status=70\n    break" in loop[stop:commit]
    teardown = script[script.index("teardown_status=0"):script.index("--finalize")]
    assert teardown.index("--phase teardown") < teardown.index("if stop_untrusted; then") \
        < teardown.index("--commit-phase teardown")


def _untrusted_control(tmp_path, kill_body: str) -> str:
    script = _guest_init()
    block = script[script.index("# untrusted-process-control begin"):
                   script.index("# untrusted-process-control end")]
    proc = tmp_path / "proc"
    return (
        f"set -eu\nsleep() {{ :; }}\nkill() {{ {kill_body} }}\n"
        + block.replace("/proc", str(proc))
    )


def _fake_process(proc, pid: int, uid: int, state: str = "S (sleeping)") -> None:
    directory = proc / str(pid)
    directory.mkdir(parents=True)
    (directory / "status").write_text(
        f"Name:\tpython\nState:\t{state}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")


def test_stop_untrusted_kills_every_untrusted_process_and_waits_for_them(tmp_path) -> None:
    import subprocess

    proc = tmp_path / "proc"
    _fake_process(proc, 1, 0)
    _fake_process(proc, 200, 65532)  # a daemon left by an earlier phase
    _fake_process(proc, 201, 65532)
    _fake_process(proc, 202, 65532, "Z (zombie)")
    killed = tmp_path / "killed"
    # The fake kill records the pid; the process dies one attempt later, as a real one may.
    body = f'echo "$2" >> "{killed}"; if [ -e "{tmp_path}/pending.$2" ]; then rm -r "{proc}/$2"; else : > "{tmp_path}/pending.$2"; fi;'
    result = subprocess.run(["sh", "-c", _untrusted_control(tmp_path, body) + "stop_untrusted && echo stopped"],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "stopped"
    assert sorted(set(killed.read_text().split())) == ["200", "201"]
    assert (proc / "1").exists() and (proc / "202").exists()
    assert not (proc / "200").exists() and not (proc / "201").exists()


def test_stop_untrusted_fails_closed_when_a_process_survives(tmp_path) -> None:
    import subprocess

    _fake_process(tmp_path / "proc", 300, 65532)
    result = subprocess.run(
        ["sh", "-c", _untrusted_control(tmp_path, ":;") + "if stop_untrusted; then echo stopped; else echo survived; fi"],
        capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "survived"
