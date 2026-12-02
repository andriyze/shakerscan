"""Fixed-function guest workload. Model-controlled command execution is absent."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import sys
import traceback

INPUT = Path("/input")
OUTPUT = Path("/output")
STATE_DIR = OUTPUT / "state"
WORK = OUTPUT / "work"
STATE = STATE_DIR / "state.json"
# Root-owned and not writable by the untrusted uid: commit_phase moves the converted model here
# (after every untrusted process is gone) so later phases cannot swap it after it is hashed.
SEALED = OUTPUT / "sealed"
CONVERTED = SEALED / "converted"
SEALED_UID = 0
SEALED_GID = 0
# Phase output is a small JSON document; root reads at most this much of it.
_PHASE_OUTPUT_LIMIT = 1024 * 1024

_PHASE_ALLOWED_FIELDS: dict[str, tuple[str, ...]] = {
    "import": (),
    "tokenizer": ("tokenizer_class",),
    "model_load": ("model_class",),
    "warmup": (),
    "inference": ("embedding_output_sha256", "embedding_shape", "embedding_known_answers_status"),
    "deserialize_convert": ("source_artifact_sha256", "target_artifact_sha256", "tensor_count"),
    "tensor_equivalence": ("tensor_inventory_equivalent", "numeric_max_abs_difference", "numeric_equivalence_status"),
    "embedding_equivalence": (
        "embedding_max_abs_difference",
        "embedding_min_cosine_similarity",
        "embedding_equivalence_status",
    ),
    "teardown": (),
}

# A known-answer digest is byte-exact evidence. Keep all CPU reduction
# libraries single-threaded before PyTorch imports so large embedding models
# cannot change floating-point reduction order between microVM executions.
for _thread_env in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"):
    os.environ[_thread_env] = "1"

_TORCH_THREAD_LIMITS_CONFIGURED = False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _open_regular_nofollow(path: Path) -> int:
    """Open ``path`` for reading only when it is a regular file reached without a final symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path.name} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _sha256_nofollow(path: Path) -> str:
    digest = hashlib.sha256()
    with os.fdopen(_open_regular_nofollow(path), "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_phase_output(path: Path) -> dict:
    """Root reads untrusted phase output without following links and within a size bound."""
    try:
        with os.fdopen(_open_regular_nofollow(path), "rb") as handle:
            raw = handle.read(_PHASE_OUTPUT_LIMIT + 1)
    except (OSError, ValueError):
        return {}
    if len(raw) > _PHASE_OUTPUT_LIMIT:
        return {}
    try:
        parsed = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _seal_converted() -> Path:
    """Move the untrusted converted tree out of the work directory and make it root-owned.

    Runs as root after every untrusted process has been killed. The tree must hold only
    directories and singly-linked regular files; ownership and modes are changed through
    descriptors opened with O_NOFOLLOW, so no link in the tree is ever followed.
    """
    source = WORK / "converted"
    if not stat.S_ISDIR(os.lstat(source).st_mode):
        raise ValueError("converted output is not a directory")
    SEALED.mkdir(mode=0o755, exist_ok=True)
    sealed = os.lstat(SEALED)
    if not stat.S_ISDIR(sealed.st_mode) or sealed.st_uid != SEALED_UID or sealed.st_mode & 0o022:
        raise ValueError("sealed output directory is not a root-owned directory")
    if os.path.lexists(CONVERTED):
        raise ValueError("converted output was already sealed")
    os.rename(source, CONVERTED)
    entries: list[tuple[Path, bool]] = []
    for dirpath, dirnames, filenames in os.walk(CONVERTED, followlinks=False):
        for name in (*dirnames, *filenames):
            path = Path(dirpath) / name
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode):
                entries.append((path, True))
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                entries.append((path, False))
            else:
                raise ValueError("converted output holds a link or a special file")
    entries.append((CONVERTED, True))
    for path, is_dir in entries:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags | (os.O_DIRECTORY if is_dir else os.O_NONBLOCK))
        try:
            mode = os.fstat(fd).st_mode
            if stat.S_ISDIR(mode) != is_dir or not (is_dir or stat.S_ISREG(mode)):
                raise ValueError("converted output changed while it was sealed")
            os.fchown(fd, SEALED_UID, SEALED_GID)
            os.fchmod(fd, 0o555 if is_dir else 0o444)
        finally:
            os.close(fd)
    return CONVERTED


def _load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, json.JSONDecodeError):
        return {"phases": {}, "errors": []}


def _save(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")))


def _phase_output_path(phase: str) -> Path:
    return WORK / f"phase.{phase}.json"


def _save_phase_output(phase: str, payload: dict) -> None:
    _phase_output_path(phase).write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _source_bin(model_path: Path) -> Path:
    candidates = sorted(model_path.glob("*.bin"))
    if len(candidates) != 1:
        raise ValueError("conversion requires exactly one top-level .bin artifact")
    return candidates[0]


def _state_dict(value):
    import torch
    if isinstance(value, dict) and isinstance(value.get("state_dict"), dict):
        value = value["state_dict"]
    if not isinstance(value, dict) or not value:
        raise ValueError("source artifact is not a non-empty state dictionary")
    normalized = {}
    for key, tensor in value.items():
        if not isinstance(key, str) or not isinstance(tensor, torch.Tensor):
            raise ValueError("source state dictionary contains a non-tensor member")
        normalized[key] = tensor.detach().cpu().contiguous()
    return normalized


def _install_transformers_compatibility() -> None:
    """Install only identity-preserving defaults required by reviewed legacy code.

    Some older Hugging Face repositories import ``Conv1D`` from
    ``transformers.modeling_utils``.  Current Transformers exposes the same
    class from ``transformers.pytorch_utils``.  Binding that exact class under
    its former public location lets the digest-pinned runtime assess the
    repository without editing model-controlled source or relaxing the loader.

    Transformers 5 computes tied-weight metadata in ``post_init``. Legacy
    remote classes that predate that contract may omit the call, so initialize
    the same empty per-instance compatibility default used before expansion.
    Models that call ``post_init`` replace it with the authoritative mapping.
    For legacy models that do not, this is a bounded compatibility choice;
    source/converted embedding equivalence checks output consistency but does
    not prove tied-weight metadata identity.

    Transformers 5 also removed the legacy ``get_head_mask`` helper. Reviewed
    remote models may still call it with the default ``head_mask=None``. Restore
    only that identity-preserving default (one ``None`` per layer); a supplied
    mask remains unsupported by the fixed ShakerScan harness and fails closed.
    """
    import transformers.modeling_utils as modeling_utils
    if not hasattr(modeling_utils, "Conv1D"):
        from transformers.pytorch_utils import Conv1D
        modeling_utils.Conv1D = Conv1D
    model_base = modeling_utils.PreTrainedModel
    if not getattr(model_base, "_shakerscan_legacy_post_init_compat", False):
        original_init = model_base.__init__

        def compatibility_init(self, *args, **kwargs):
            original_init(self, *args, **kwargs)
            if not hasattr(self, "all_tied_weights_keys"):
                self.all_tied_weights_keys = {}

        model_base.__init__ = compatibility_init
        model_base._shakerscan_legacy_post_init_compat = True
    if not hasattr(model_base, "get_head_mask"):
        def compatibility_get_head_mask(
            self, head_mask, num_hidden_layers, is_attention_chunked=False,
        ):
            del self, is_attention_chunked
            if head_mask is not None:
                raise ValueError(
                    "the fixed model-intake loader does not accept an explicit attention head mask"
                )
            return [None] * int(num_hidden_layers)

        model_base.get_head_mask = compatibility_get_head_mask
        model_base._shakerscan_legacy_head_mask_compat = True


def _configure_deterministic_torch(torch) -> None:
    global _TORCH_THREAD_LIMITS_CONFIGURED
    # PyTorch only permits set_num_interop_threads before parallel work starts
    # and at most once per process. Conversion equivalence deliberately loads
    # the source and converted model in the same bounded phase, so make the
    # process-wide thread setup idempotent while reseeding each evaluation.
    if not _TORCH_THREAD_LIMITS_CONFIGURED:
        torch.set_num_threads(1)
        torch.set_num_interop_threads(1)
        _TORCH_THREAD_LIMITS_CONFIGURED = True
    torch.manual_seed(0)
    torch.use_deterministic_algorithms(True)


def _mean_embeddings(model_path: Path, texts: list[str], *, trust: bool, safe: bool):
    import gc
    import torch
    # Compare the two serializers under one deterministic CPU execution
    # contract. Parallel reduction order can otherwise introduce small output
    # drift even when every source and target tensor is byte-equivalent.
    _configure_deterministic_torch(torch)
    _install_transformers_compatibility()
    from transformers import AutoModel, AutoTokenizer
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True, trust_remote_code=trust)
    model = AutoModel.from_pretrained(
        model_path, local_files_only=True, trust_remote_code=trust, use_safetensors=safe,
    ).eval()
    encoded = tokenizer(texts, padding=True, truncation=True, return_tensors="pt")
    with torch.inference_mode():
        output = model(**encoded)
    hidden = output.last_hidden_state
    mask = encoded.get("attention_mask", torch.ones(hidden.shape[:2], dtype=hidden.dtype)).unsqueeze(-1)
    vectors = ((hidden * mask).sum(1) / mask.sum(1).clamp(min=1)).detach().to(torch.float32).cpu().clone()
    # Source and converted serializers are evaluated sequentially in one
    # phase. Drop every model-owned object before loading the second copy so a
    # large model cannot retain both parameter sets through Python cycles.
    del output, hidden, mask, encoded, model, tokenizer
    gc.collect()
    return vectors


def _job_artifact(model_path: Path, job: dict) -> Path:
    relative = Path(str(job.get("artifact_path") or ""))
    if not relative.parts or relative.is_absolute() or ".." in relative.parts:
        raise ValueError("loader profile artifact path is unsafe")
    artifact = model_path / relative
    if not artifact.is_file() or artifact.is_symlink():
        raise ValueError("loader profile artifact is missing")
    return artifact


def _onnx_embeddings(model_path: Path, texts: list[str], job: dict):
    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True, trust_remote_code=False)
    encoded = tokenizer(texts, padding=True, truncation=True, return_tensors="np")
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    session = ort.InferenceSession(
        str(_job_artifact(model_path, job)),
        sess_options=options,
        providers=["CPUExecutionProvider"],
    )
    input_names = {item.name for item in session.get_inputs()}
    inputs = {
        name: np.asarray(value)
        for name, value in encoded.items()
        if name in input_names
    }
    missing = input_names - set(inputs)
    if missing:
        raise ValueError(f"tokenizer did not produce required ONNX inputs: {sorted(missing)}")
    outputs = session.run(None, inputs)
    if not outputs:
        raise ValueError("ONNX model produced no outputs")
    hidden = np.asarray(outputs[0])
    if hidden.ndim == 3:
        mask = np.asarray(encoded.get("attention_mask", np.ones(hidden.shape[:2], dtype=np.int64)))
        expanded = np.expand_dims(mask, -1).astype(hidden.dtype, copy=False)
        vectors = (hidden * expanded).sum(axis=1) / np.clip(expanded.sum(axis=1), 1, None)
    elif hidden.ndim == 2:
        vectors = hidden
    else:
        raise ValueError(f"unsupported ONNX embedding output rank: {hidden.ndim}")
    return np.ascontiguousarray(vectors, dtype=np.float32), session


def inventory() -> None:
    interfaces = sorted(name for _idx, name in socket.if_nameindex())
    print(json.dumps({"guest_interfaces": interfaces}, sort_keys=True))


def run_phase(phase: str) -> None:
    state: dict = {"phases": {}, "errors": []}
    job = json.loads((INPUT / "job.json").read_text())
    model_path = INPUT / "model"
    profile_id = str(job.get("profile_id") or "")
    onnx_profile = profile_id == "onnx-embedding"
    try:
        if phase == "import":
            if onnx_profile:
                import onnxruntime  # noqa: F401
                import transformers  # noqa: F401
            else:
                import torch  # noqa: F401
                import transformers  # noqa: F401
                _install_transformers_compatibility()
            state["phases"][phase] = "PASS"
        elif phase == "tokenizer":
            _install_transformers_compatibility()
            from transformers import AutoTokenizer
            trust = bool(job.get("trust_remote_code"))
            tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True, trust_remote_code=trust)
            state["tokenizer_class"] = f"{tokenizer.__class__.__module__}.{tokenizer.__class__.__name__}"
            state["phases"][phase] = "PASS"
        elif phase == "model_load":
            if onnx_profile:
                _vectors, session = _onnx_embeddings(model_path, ["bounded model load"], job)
                state["model_class"] = f"{session.__class__.__module__}.{session.__class__.__name__}"
            else:
                _install_transformers_compatibility()
                from transformers import AutoModel
                trust = bool(job.get("trust_remote_code"))
                model = AutoModel.from_pretrained(
                    model_path, local_files_only=True, trust_remote_code=trust,
                    use_safetensors=not bool(job.get("allow_pickle")),
                )
                state["model_class"] = f"{model.__class__.__module__}.{model.__class__.__name__}"
            state["phases"][phase] = "PASS"
        elif phase == "warmup":
            if onnx_profile:
                _onnx_embeddings(model_path, ["bounded warmup"], job)
            else:
                import torch
                _configure_deterministic_torch(torch)
                _install_transformers_compatibility()
                from transformers import AutoModel, AutoTokenizer
                trust = bool(job.get("trust_remote_code"))
                tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True, trust_remote_code=trust)
                model = AutoModel.from_pretrained(
                    model_path, local_files_only=True, trust_remote_code=trust,
                    use_safetensors=not bool(job.get("allow_pickle")),
                ).eval()
                encoded = tokenizer(["bounded warmup"], padding=True, truncation=True, return_tensors="pt")
                with torch.inference_mode():
                    model(**encoded)
            state["phases"][phase] = "PASS"
        elif phase == "inference":
            texts = job.get("known_answer_inputs") or ["security review", "knowledge graph embedding"]
            if onnx_profile:
                vectors, _session = _onnx_embeddings(model_path, texts, job)
                vector_bytes = vectors.tobytes()
                shape = list(vectors.shape)
            else:
                import torch
                _configure_deterministic_torch(torch)
                _install_transformers_compatibility()
                from transformers import AutoModel, AutoTokenizer
                trust = bool(job.get("trust_remote_code"))
                tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True, trust_remote_code=trust)
                model = AutoModel.from_pretrained(
                    model_path, local_files_only=True, trust_remote_code=trust,
                    use_safetensors=not bool(job.get("allow_pickle")),
                ).eval()
                encoded = tokenizer(texts, padding=True, truncation=True, return_tensors="pt")
                with torch.inference_mode():
                    output = model(**encoded)
                hidden = output.last_hidden_state
                mask = encoded.get("attention_mask", torch.ones(hidden.shape[:2], dtype=hidden.dtype)).unsqueeze(-1)
                vectors = (hidden * mask).sum(1) / mask.sum(1).clamp(min=1)
                vector_bytes = vectors.detach().to(torch.float32).cpu().contiguous().numpy().tobytes()
                shape = list(vectors.shape)
            state["embedding_output_sha256"] = hashlib.sha256(vector_bytes).hexdigest()
            state["embedding_shape"] = shape
            expected = job.get("known_answer_embedding_sha256")
            state["embedding_known_answers_status"] = (
                "NOT_CONFIGURED" if not expected
                else "PASS" if expected == state["embedding_output_sha256"]
                else "FAIL"
            )
            state["phases"][phase] = state["embedding_known_answers_status"]
            if state["embedding_known_answers_status"] == "NOT_CONFIGURED":
                # A calibration run: nothing to compare against yet. The observed digest is in
                # the receipt for the review to pin; the phase cannot pass without a reference.
                raise ValueError(
                    "no known-answer embedding digest is configured for this run; "
                    "the observed digest is recorded for calibration"
                )
            if state["embedding_known_answers_status"] != "PASS":
                raise ValueError("known-answer embedding digest does not match the configured value")
        elif phase == "deserialize_convert":
            import shutil
            import torch
            from safetensors.torch import save_file
            source = _source_bin(model_path)
            tensors = _state_dict(torch.load(source, map_location="cpu", weights_only=True))
            converted = WORK / "converted"
            converted.mkdir(exist_ok=False)
            for item in sorted(model_path.rglob("*")):
                if not item.is_file() or item.is_symlink() or item.suffix.lower() in {".bin", ".pt", ".pth", ".ckpt", ".safetensors"}:
                    continue
                relative = item.relative_to(model_path)
                target = converted / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item, target)
            target = converted / "model.safetensors"
            save_file(tensors, target)
            state["source_artifact_sha256"] = _sha256(source)
            state["target_artifact_sha256"] = _sha256(target)
            state["tensor_count"] = len(tensors)
            state["phases"][phase] = "PASS"
        elif phase == "tensor_equivalence":
            import torch
            from safetensors.torch import load_file
            source = _state_dict(torch.load(_source_bin(model_path), map_location="cpu", weights_only=True))
            target = load_file(CONVERTED / "model.safetensors", device="cpu")
            if set(source) != set(target):
                raise ValueError("converted tensor key inventory differs")
            max_abs = 0.0
            for key in sorted(source):
                if source[key].shape != target[key].shape or source[key].dtype != target[key].dtype:
                    raise ValueError(f"converted tensor metadata differs: {key}")
                if source[key].numel():
                    difference = (source[key].to(torch.float64) - target[key].to(torch.float64)).abs().max().item()
                    max_abs = max(max_abs, float(difference))
            state["tensor_inventory_equivalent"] = True
            state["numeric_max_abs_difference"] = max_abs
            state["numeric_equivalence_status"] = "PASS" if max_abs == 0.0 else "FAIL"
            state["phases"][phase] = "PASS" if max_abs == 0.0 else "FAIL"
            if max_abs != 0.0:
                raise ValueError("converted tensor values differ")
        elif phase == "embedding_equivalence":
            import torch
            texts = job.get("known_answer_inputs") or ["security review", "knowledge graph embedding"]
            trust = bool(job.get("trust_remote_code"))
            source_vectors = _mean_embeddings(model_path, texts, trust=trust, safe=False)
            target_vectors = _mean_embeddings(CONVERTED, texts, trust=trust, safe=True)
            if source_vectors.shape != target_vectors.shape:
                raise ValueError("converted embedding shape differs")
            max_abs = float((source_vectors - target_vectors).abs().max().item()) if source_vectors.numel() else 0.0
            cosine = torch.nn.functional.cosine_similarity(source_vectors, target_vectors, dim=-1)
            min_cosine = float(cosine.min().item()) if cosine.numel() else 1.0
            state["embedding_max_abs_difference"] = max_abs
            state["embedding_min_cosine_similarity"] = min_cosine
            state["embedding_equivalence_status"] = "PASS" if max_abs <= 1e-6 and min_cosine >= 0.999999 else "FAIL"
            state["phases"][phase] = state["embedding_equivalence_status"]
            if state["embedding_equivalence_status"] != "PASS":
                raise ValueError("converted embeddings differ")
        elif phase == "teardown":
            import gc
            gc.collect()
            state["phases"][phase] = "PASS"
        else:
            raise ValueError("unsupported phase")
    except Exception as exc:
        if not (phase == "inference" and state.get("embedding_known_answers_status") == "NOT_CONFIGURED"):
            state["phases"][phase] = "FAIL"
        state["errors"].append({"phase": phase, "type": type(exc).__name__, "message": str(exc)[:2000]})
        (WORK / f"error.{phase}.txt").write_text(traceback.format_exc()[-8000:])
        _save_phase_output(phase, state)
        raise
    _save_phase_output(phase, state)


def commit_phase(phase: str, exit_code: int) -> None:
    """Merge one phase's bounded output into root-owned state.json."""
    state = _load_state()
    state.setdefault("phases", {})
    state.setdefault("errors", [])
    raw_output = _read_phase_output(_phase_output_path(phase))

    for key in _PHASE_ALLOWED_FIELDS.get(phase, ()):
        if key in raw_output:
            state[key] = raw_output[key]

    raw_errors = raw_output.get("errors")
    if isinstance(raw_errors, list):
        for err in raw_errors[:5]:
            if isinstance(err, dict):
                state["errors"].append({
                    "phase": phase,
                    "type": str(err.get("type") or "Error")[:200],
                    "message": str(err.get("message") or "")[:2000],
                })

    if phase == "deserialize_convert" and exit_code == 0:
        # Root seals the converted tree outside the untrusted work directory, then recomputes
        # source/target digests from the read-only artifacts, so untrusted code in later
        # phases can neither forge artifact provenance nor swap the tree after hashing.
        try:
            source = _source_bin(INPUT / "model")
            converted_target = _seal_converted() / "model.safetensors"
            state["source_artifact_sha256"] = _sha256(source)
            state["target_artifact_sha256"] = _sha256_nofollow(converted_target)
        except Exception:
            state.pop("source_artifact_sha256", None)
            state.pop("target_artifact_sha256", None)
            exit_code = 1

    if exit_code == 0:
        reported_status = raw_output.get("phases", {}).get(phase) if isinstance(raw_output.get("phases"), dict) else None
        state["phases"][phase] = "PASS" if reported_status == "PASS" else "FAIL"
    elif phase == "inference" and state.get("embedding_known_answers_status") == "NOT_CONFIGURED":
        state["phases"][phase] = "NOT_CONFIGURED"
    else:
        state["phases"][phase] = "FAIL"

    _save(state)


def finalize(status: int) -> None:
    state = _load_state()
    try:
        interfaces = json.loads((OUTPUT / "interfaces.json").read_text()).get("guest_interfaces", [])
    except (OSError, json.JSONDecodeError):
        interfaces = []
    job = json.loads((INPUT / "job.json").read_text())
    mode = job.get("mode")
    required = (
        ("import", "tokenizer", "model_load", "warmup", "inference", "teardown")
        if mode == "runtime"
        else ("import", "deserialize_convert", "tensor_equivalence", "embedding_equivalence", "teardown")
    )
    result = {
        "status": "PASS" if status == 0 and all(state.get("phases", {}).get(p) == "PASS" for p in required) else "FAIL",
        "mode": mode,
        "artifact_loaded": state.get("phases", {}).get("model_load") == "PASS",
        "model_loaded": state.get("phases", {}).get("model_load") == "PASS",
        "embedding_known_answers_status": state.get("embedding_known_answers_status", "NOT_RUN"),
        "embedding_output_sha256": state.get("embedding_output_sha256"),
        "embedding_shape": state.get("embedding_shape"),
        "guest_interfaces": interfaces,
        "phases": state.get("phases", {}),
        "errors": state.get("errors", []),
        "source_artifact_sha256": state.get("source_artifact_sha256"),
        "target_artifact_sha256": state.get("target_artifact_sha256"),
        "tensor_count": state.get("tensor_count"),
        "tensor_inventory_equivalent": state.get("tensor_inventory_equivalent"),
        "numeric_max_abs_difference": state.get("numeric_max_abs_difference"),
        "numeric_equivalence_status": state.get("numeric_equivalence_status"),
        "embedding_max_abs_difference": state.get("embedding_max_abs_difference"),
        "embedding_min_cosine_similarity": state.get("embedding_min_cosine_similarity"),
        "embedding_equivalence_status": state.get("embedding_equivalence_status"),
    }
    (OUTPUT / "result.json").write_text(json.dumps(result, sort_keys=True, separators=(",", ":")))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", action="store_true")
    parser.add_argument("--phase", choices=(
        "import", "tokenizer", "model_load", "warmup", "inference", "teardown",
        "deserialize_convert", "tensor_equivalence", "embedding_equivalence",
    ))
    parser.add_argument("--commit-phase", nargs=2, metavar=("PHASE", "EXIT_CODE"))
    parser.add_argument("--finalize", type=int)
    args = parser.parse_args()
    if args.inventory:
        inventory()
    elif args.phase:
        run_phase(args.phase)
    elif args.commit_phase is not None:
        phase_name, exit_code_raw = args.commit_phase
        if phase_name not in _PHASE_ALLOWED_FIELDS:
            parser.error("unsupported commit phase")
        commit_phase(phase_name, int(exit_code_raw))
    elif args.finalize is not None:
        finalize(args.finalize)
    else:
        parser.error("one fixed operation is required")
    return 0


if __name__ == "__main__":
    sys.exit(main())
