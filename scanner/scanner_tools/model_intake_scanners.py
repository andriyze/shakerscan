"""Generated Model Intake scanner evidence and bounded plug-in execution."""

from __future__ import annotations

import ast
import configparser
import dataclasses
import hashlib
import json
import os
import pickletools
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse
import zipfile

import yaml
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


SCANNER_RESULT_SCHEMA = "model-intake-scanner-result/v1"
NORMALIZED_STATUSES = {
    "PASS",
    "FAIL",
    "WARNING",
    "NOT_APPLICABLE",
    "UNSUPPORTED",
    "TIMEOUT",
    "CRASHED",
    "INCOMPLETE",
    "SKIPPED_BY_POLICY",
    "REVIEW_REQUIRED",
    "NOT_RUN",
}
NON_PASS_STATUSES = {
    "FAIL", "WARNING", "UNSUPPORTED", "TIMEOUT", "CRASHED", "INCOMPLETE",
    "REVIEW_REQUIRED", "NOT_RUN",
}
REQUIRED_NON_PASS_STATUSES = NON_PASS_STATUSES | {"SKIPPED_BY_POLICY"}
MAX_SCANNER_OUTPUT_BYTES = 20_000_000
MAX_SOURCE_FILE_BYTES = 2_000_000
MAX_PICKLE_MEMBER_BYTES = 100_000_000
MAX_PICKLE_ARCHIVE_MEMBERS = 5_000
MAX_SOURCE_FILES = 10_000
MAX_SUBJECT_FILES = 10_000
ADAPTER_SELF_TEST_PATH = os.getenv(
    "SHAKERSCAN_MODEL_INTAKE_ADAPTER_SELF_TEST",
    "/opt/model-intake-tools/self-test.json",
)
DEFAULT_MAX_RULE_AGE_DAYS = 90
DEFAULT_MAX_DATABASE_AGE_DAYS = 14
TRIVY_CACHE_DIR = Path(os.getenv("SHAKERSCAN_TRIVY_CACHE_DIR", "/opt/trivy-cache"))
DEFAULT_RUNTIME_PROFILE_LOCK = os.getenv(
    "SHAKERSCAN_MODEL_INTAKE_RUNTIME_LOCK",
    "/opt/model-intake-locks/firecracker-runtime.lock",
)
RUNTIME_PROFILE_ID = "shakerscan-firecracker-python312-cpu/v1"
IMPORT_DISTRIBUTION_NAMES = {
    "cv2": "opencv-python",
    "huggingface_hub": "huggingface-hub",
    "pil": "Pillow",
    "regex": "regex",
    "safetensors": "safetensors",
    "sentence_transformers": "sentence-transformers",
    "sentencepiece": "sentencepiece",
    "sklearn": "scikit-learn",
    "torch": "torch",
    "tokenizers": "tokenizers",
    "transformers": "transformers",
    "yaml": "PyYAML",
}


@dataclass(frozen=True)
class ScannerSpec:
    name: str
    executable: str
    args: tuple[str, ...]
    version_args: tuple[str, ...] = ("--version",)
    timeout_seconds: int = 300
    required: bool = False
    parser: Callable[[str, str, int], tuple[str, list[dict[str, Any]], dict[str, Any]]] | None = None
    result_file: str | None = None
    adapter_kind: str = "evidence_scanner"
    applicability: str = "always"
    target_scope: str = "repository"
    enabled_by_default: bool = False
    required_profiles: tuple[str, ...] = ()
    rules_path: str | None = None
    # Rules written in this repository and copied into the image are versioned by the
    # release and identified by sha256; only downloaded rule sets have an age to measure.
    rules_bundled: bool = False
    database_path: str | None = None


EXTERNAL_SCANNERS: tuple[ScannerSpec, ...] = (
    ScannerSpec(
        "modelscan", "modelscan",
        ("-p", "{subject}", "-r", "json", "-o", "{scratch}/modelscan.json"),
        applicability="serialized_model", target_scope="artifact", enabled_by_default=True,
        required_profiles=("strict",),
        result_file="modelscan.json",
    ),
    ScannerSpec(
        "semgrep", "semgrep",
        ("scan", "--config", "/app/scanner_tools/model_intake_semgrep.yml", "--json", "--metrics", "off", "--disable-version-check", "{subject}"),
        applicability="repository_code", enabled_by_default=True, required_profiles=("strict",),
        rules_path="/app/scanner_tools/model_intake_semgrep.yml", rules_bundled=True,
    ),
    ScannerSpec(
        "fickling", "fickling", ("--check-safety", "-p", "{subject}"),
        applicability="pickle_model", target_scope="artifact", enabled_by_default=True,
        required_profiles=("strict",),
    ),
    ScannerSpec(
        "trivy", "trivy",
        (
            "fs", "--scanners", "vuln,secret,misconfig,license", "--format", "json",
            "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
            "--offline-scan", "--disable-telemetry", "--skip-version-check",
            "--cache-dir", "/opt/trivy-cache", "{subject}",
        ),
        applicability="repository_compliance", enabled_by_default=True, required_profiles=("strict",),
        database_path="/opt/trivy-cache/db/metadata.json",
    ),
    ScannerSpec(
        "osv-scanner", "osv-scanner",
        (
            "scan", "source", "--offline", "--format", "json",
            # v2.5.0's CLI passes its hidden local-db-path flag directly to
            # the offline matcher; relying only on the older documented
            # environment variable makes an existing database look absent.
            "--local-db-path", "/opt/osv-cache",
            "--lockfile", "osv-scanner:{subject}/osv-scanner.json",
        ),
        applicability="resolved_python_dependencies", target_scope="dependency_evidence",
        enabled_by_default=True, required_profiles=("strict",),
        database_path="/opt/osv-cache/metadata.json",
    ),
    ScannerSpec(
        "pip-audit", "pip-audit-offline",
        ("--input", "{subject}/runtime-components.json", "--format", "json"),
        applicability="resolved_python_dependencies", target_scope="dependency_evidence",
        enabled_by_default=True, required_profiles=("strict",),
        database_path="/opt/pip-audit-cache/metadata.json",
    ),
)
BUILTIN_SCANNER_NAMES = {
    "python-pickletools",
    "python-ast-security",
    "shakerscan-secret-rules",
    "shakerscan-malware-rules",
    "shakerscan-sbom",
    "shakerscan-native-binary-inventory",
    "shakerscan-license-inventory",
    "shakerscan-runtime-dependencies",
}

SERIALIZED_MODEL_EXTENSIONS = {
    ".bin", ".ckpt", ".h5", ".hdf5", ".joblib", ".keras", ".mar", ".pb",
    ".pickle", ".pkl", ".pt", ".pth",
}
PICKLE_MODEL_EXTENSIONS = {".bin", ".ckpt", ".joblib", ".mar", ".pickle", ".pkl", ".pt", ".pth"}
CODE_AND_CONFIG_EXTENSIONS = {
    ".bash", ".cfg", ".ini", ".js", ".json", ".jsx", ".py", ".sh", ".toml",
    ".ts", ".tsx", ".yaml", ".yml",
}
DEPENDENCY_FILENAMES = {
    "cargo.lock", "cargo.toml", "composer.lock", "composer.json", "environment.yml",
    "gemfile", "gemfile.lock", "go.mod", "go.sum", "package-lock.json", "package.json",
    "pipfile", "pipfile.lock", "poetry.lock", "pyproject.toml", "requirements.txt",
    "setup.cfg", "setup.py", "uv.lock", "yarn.lock",
}
PYTHON_DEPENDENCY_FILENAMES = {
    "environment.yml", "pipfile", "pipfile.lock", "poetry.lock", "pyproject.toml",
    "requirements.txt", "setup.cfg", "setup.py", "uv.lock",
}


def _candidate_files(subject_path: Path) -> list[Path]:
    if subject_path.is_file():
        return [subject_path]
    files, _, _ = _subject_file_inventory(subject_path)
    return files


def scanner_applicability(spec: ScannerSpec, subject_path: Path) -> dict[str, Any]:
    """Resolve applicability from immutable subject facts, never a model/repository name."""
    files = _candidate_files(subject_path)
    names = {path.name.lower() for path in files}
    suffixes = {path.suffix.lower() for path in files}
    reason = "applicable_to_all_complete_subjects"
    applicable = True
    if spec.applicability == "serialized_model":
        applicable = bool(suffixes & SERIALIZED_MODEL_EXTENSIONS)
        reason = "serialized_model_artifact_present" if applicable else "no_supported_serialized_model_artifact"
    elif spec.applicability == "pickle_model":
        applicable = bool(suffixes & PICKLE_MODEL_EXTENSIONS)
        reason = "pickle_backed_artifact_present" if applicable else "no_pickle_backed_artifact"
        if applicable and spec.name == "fickling" and any(
            path.suffix.lower() in PICKLE_MODEL_EXTENSIONS and zipfile.is_zipfile(path)
            for path in files
        ):
            applicable = False
            reason = "pytorch_zip_not_supported_by_fickling"
    elif spec.applicability == "repository_code":
        applicable = subject_path.is_dir() and any(
            path.suffix.lower() in CODE_AND_CONFIG_EXTENSIONS or path.name.lower() in {"dockerfile", "containerfile"}
            for path in files
        )
        reason = "repository_code_or_configuration_present" if applicable else "no_repository_code_or_configuration"
    elif spec.applicability == "dependency_repository":
        applicable = subject_path.is_dir() and bool(names & DEPENDENCY_FILENAMES)
        reason = "dependency_manifest_present" if applicable else "no_dependency_manifest"
    elif spec.applicability == "repository_compliance":
        applicable = subject_path.is_dir()
        reason = "complete_repository_snapshot" if applicable else "repository_snapshot_required"
    elif spec.applicability == "python_dependency_repository":
        applicable = subject_path.is_dir() and bool(names & PYTHON_DEPENDENCY_FILENAMES)
        reason = "python_dependency_manifest_present" if applicable else "no_python_dependency_manifest"
    elif spec.applicability == "resolved_python_dependencies":
        applicable = subject_path.is_dir() and {
            "requirements.txt", "runtime-components.json", "osv-scanner.json",
        }.issubset(names)
        reason = "resolved_fixed_runtime_evidence" if applicable else "resolved_runtime_evidence_missing"
    return {
        "applicable": applicable,
        "reason": reason,
        "files_considered": len(files),
        "applicability": spec.applicability,
    }


def resolve_scanner_plan(
    subject_path: Path,
    *,
    requested_names: set[str] | None = None,
    profile: str = "baseline",
    evidence_scope: str = "repository",
) -> list[dict[str, Any]]:
    """Build a non-weakenable, applicability-aware external scanner plan."""
    strict = profile == "strict"
    plan: list[dict[str, Any]] = []
    for spec in EXTERNAL_SCANNERS:
        dependency_adapter = spec.target_scope == "dependency_evidence"
        if evidence_scope == "dependency_evidence" and not dependency_adapter:
            continue
        if evidence_scope != "dependency_evidence" and dependency_adapter:
            continue
        applicability = scanner_applicability(spec, subject_path)
        requested = requested_names is not None and spec.name in requested_names
        required = bool(applicability["applicable"]) and (requested or (
            strict and profile in spec.required_profiles and bool(applicability["applicable"])
        ))
        selected = requested or (requested_names is None and spec.enabled_by_default) or required
        if not selected and not required:
            continue
        plan.append({
            "spec": dataclasses.replace(spec, required=required),
            "selected": selected,
            "requested": requested,
            "required": required,
            "requirement_source": (
                "caller_requested" if requested and applicability["applicable"]
                else "strict_profile" if required
                else "not_applicable" if not applicability["applicable"]
                else "default_optional"
            ),
            **applicability,
        })
    return plan


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()


def _scanner_result(
    *,
    name: str,
    version: str | None,
    status: str,
    subject: dict[str, Any],
    started_at: str,
    finished_at: str,
    findings: list[dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    execution: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if status not in NORMALIZED_STATUSES:
        raise ValueError(f"invalid normalized scanner status: {status}")
    payload = {
        "schema_version": SCANNER_RESULT_SCHEMA,
        "provenance_class": "shakerscan_generated",
        "scanner": {
            "name": name,
            "version": version,
            "worker_image_digest": os.getenv("SHAKERSCAN_WORKER_IMAGE_DIGEST") or None,
        },
        "subject": subject,
        "execution": {
            "status": status,
            "started_at": started_at,
            "finished_at": finished_at,
            "network_policy": "seccomp_external_socket_domains_and_io_uring_denied",
            **(execution or {}),
        },
        "coverage": coverage or {},
        "findings": findings or [],
        "summary": summary or {},
    }
    payload["evidence_sha256"] = _sha256_json(payload)
    return payload


def _bounded_command(executable: str, args: tuple[str, ...] | list[str]) -> list[str]:
    launcher = Path(__file__).with_name("bounded_exec.py")
    # Go and OCaml adapters reserve large sparse virtual address ranges. Their
    # resident memory remains bounded by the worker cgroup; RLIMIT_AS would
    # otherwise make OSV's local ZIP-backed advisory database look absent.
    options = ["--no-address-space-limit"] if Path(executable).name in {
        "semgrep", "trivy", "osv-scanner",
    } else []
    return [sys.executable, str(launcher), *options, "--", executable, *args]


def _safe_environment(scratch: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_PROXY": "*",
        "no_proxy": "*",
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/opt/osv-cache",
        # OpenBLAS sizes per-thread buffers from the CPU count. On a many-core host (a 96-vCPU
        # metal instance) that allocation fails and modelscan dies before it scans anything:
        # "OpenBLAS error: Memory allocation still failed after 10 retries". The scanners are
        # not BLAS bound; one thread is correct here, and the image self-test runs through
        # this same sanitized environment.
        "OPENBLAS_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "MKL_NUM_THREADS": "1",
    }


def _prepare_unprivileged_scratch(scratch: Path) -> None:
    """Make a temporary working directory writable after the scanner UID drop."""
    if os.geteuid() != 0:
        return
    try:
        account = pwd.getpwnam("scanner")
    except KeyError:
        return
    os.chown(scratch, account.pw_uid, account.pw_gid)
    os.chmod(scratch, 0o700)


def _prepare_unprivileged_paths(subject_path: Path, scratch: Path) -> None:
    """Make the disposable scan view readable and scratch writable after UID drop."""
    _prepare_unprivileged_scratch(scratch)
    if os.geteuid() != 0:
        return
    try:
        pwd.getpwnam("scanner")
    except KeyError:
        return
    # TemporaryDirectory creates its root as 0700. The scanner only needs
    # traversal to the copied, read-only subject view beneath it.
    # Selected artifacts can live at
    # /tmp/model-intake-subject-*/snapshot/model.bin. Make every directory
    # inside that disposable view traversable; changing only the immediate
    # parent leaves the outer TemporaryDirectory at 0700.
    disposable_parents: list[Path] = []
    disposable_root_found = False
    for parent in subject_path.parents:
        disposable_parents.append(parent)
        if parent.name.startswith("model-intake-subject-"):
            disposable_root_found = True
            break
    for parent in disposable_parents if disposable_root_found else [subject_path.parent]:
        os.chmod(parent, 0o711)
    if subject_path.is_dir():
        for root, directories, filenames in os.walk(subject_path):
            os.chmod(root, 0o555)
            for directory in directories:
                os.chmod(Path(root) / directory, 0o555)
            for filename in filenames:
                os.chmod(Path(root) / filename, 0o444)
    else:
        os.chmod(subject_path, 0o444)


def _read_bounded(path: Path, limit: int = MAX_SCANNER_OUTPUT_BYTES) -> tuple[str, bool]:
    size = path.stat().st_size if path.exists() else 0
    with path.open("rb") as handle:
        raw = handle.read(limit + 1)
    return raw[:limit].decode("utf-8", "replace"), size > limit or len(raw) > limit


def _output_digest(paths: list[Path]) -> str:
    digest = hashlib.sha256()
    for index, path in enumerate(paths):
        if index:
            digest.update(b"\0")
        if not path.is_file():
            continue
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()


def _tool_version(executable: str, args: tuple[str, ...], env: dict[str, str], cwd: Path) -> str | None:
    command = _bounded_command(executable, args)
    resolved = Path(executable).resolve()
    # Semgrep's full CLI startup can exceed the bounded five-second version
    # probe even though the scanner itself is healthy. Read the installed
    # distribution metadata through the same pinned virtualenv instead; this
    # remains sandboxed and returns the exact packaged version quickly.
    if resolved.name == "semgrep":
        venv_python = resolved.parent / "python"
        if venv_python.is_file():
            command = _bounded_command(
                str(venv_python),
                ("-c", "from importlib.metadata import version; print(version('semgrep'))"),
            )
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (completed.stdout or completed.stderr or "").strip().splitlines()
    return output[0][:300] if output else None


def _default_external_parser(stdout: str, stderr: str, exit_code: int) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    return "INCOMPLETE", [], {
        "error": "scanner_parser_contract_missing",
        "exit_code": exit_code,
        "stdout_sha256": hashlib.sha256(stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
    }


def _json_output(stdout: str) -> Any:
    if not stdout.strip():
        raise ValueError("empty scanner output")
    return json.loads(stdout)


def _modelscan_json_output(stdout: str) -> Any:
    """Parse ModelScan's JSON after its documented human-readable preamble."""
    offsets = [offset for marker in ("{", "[") if (offset := stdout.find(marker)) >= 0]
    if not offsets:
        raise ValueError("modelscan JSON payload missing")
    offset = min(offsets)
    preamble = stdout[:offset].strip()
    if preamble and any(
        not line.startswith(("No settings file detected", "Scanning "))
        for line in preamble.splitlines()
        if line.strip()
    ):
        raise ValueError("unexpected modelscan output preamble")
    parsed, end = json.JSONDecoder().raw_decode(stdout[offset:])
    if stdout[offset + end:].strip():
        raise ValueError("unexpected modelscan output trailer")
    return parsed


def _external_finding(scanner: str, item: Any, severity: str = "high") -> dict[str, Any]:
    return {
        "id": f"{scanner}_finding",
        "severity": severity,
        "evidence_sha256": _sha256_json(item),
    }


def _modelscan_finding(item: Any) -> dict[str, Any]:
    """Keep ModelScan's actionable classification without copying pickle payload data."""
    normalized = _external_finding("modelscan", item, "critical")
    if not isinstance(item, dict):
        return normalized
    operator = str(item.get("operator") or item.get("opcode") or "").strip()
    module = str(item.get("module") or "").strip()
    function = str(item.get("function") or item.get("name") or "").strip()
    message = str(item.get("message") or item.get("description") or "").strip()
    path = str(item.get("path") or item.get("file") or "").strip().replace("\\", "/")
    if operator:
        normalized["operator"] = operator[:120]
    if module or function:
        normalized["call"] = ".".join(value for value in (module, function) if value)[:300]
    if message:
        normalized["message"] = re.sub(r"\s+", " ", message)[:500]
    if path and not path.startswith("/") and ".." not in path.split("/"):
        normalized["path"] = path[:500]
    normalized["classification"] = "unsafe_serialization_primitive"
    return normalized


def _trivy_vulnerability_finding(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        return _external_finding("trivy", item)
    aliases = sorted({
        str(value) for value in [
            item.get("VulnerabilityID"),
            *(item.get("Aliases") if isinstance(item.get("Aliases"), list) else []),
        ] if str(value or "").strip()
    })
    normalized = {
        "id": _canonical_vulnerability_id(aliases),
        "severity": str(item.get("Severity") or "unknown").lower(),
        "package": str(item.get("PkgName") or item.get("PkgID") or "unknown")[:300],
        "installed_version": str(item.get("InstalledVersion") or "unknown")[:100],
        "fixed_versions": [str(item["FixedVersion"])[:100]] if item.get("FixedVersion") else [],
        "aliases": aliases,
        "source": "trivy",
        "classification": "known_package_vulnerability",
    }
    normalized["evidence_sha256"] = _sha256_json(normalized)
    return normalized


def _semgrep_finding(item: Any) -> dict[str, Any]:
    """Keep actionable, content-free Semgrep coordinates in normalized evidence."""
    if not isinstance(item, dict):
        return _external_finding("semgrep", item)
    extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    start = item.get("start") if isinstance(item.get("start"), dict) else {}
    semgrep_severity = str(extra.get("severity") or "ERROR").upper()
    severity = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(semgrep_severity, "high")
    path = str(item.get("path") or "")
    normalized = _external_finding("semgrep", item, severity)
    normalized.update({
        "rule_id": str(item.get("check_id") or "unknown"),
        "path": Path(path).name if path else None,
        "line": int(start["line"]) if isinstance(start.get("line"), int) else None,
        "message": str(extra.get("message") or "Semgrep rule matched")[:500],
        "tool_severity": semgrep_severity,
        "classification": (
            "prohibited_capability" if semgrep_severity == "ERROR"
            else "review_required" if semgrep_severity == "WARNING"
            else "informational"
        ),
    })
    return {key: value for key, value in normalized.items() if value is not None}


def _canonical_vulnerability_id(ids: list[str]) -> str:
    values = sorted({str(item).strip() for item in ids if str(item).strip()})
    return next((item for item in values if item.startswith("CVE-")), values[0] if values else "UNKNOWN")


def _cvss_severity(value: Any) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _osv_findings(parsed: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    results = parsed.get("results") if isinstance(parsed, dict) else None
    if not isinstance(results, list):
        raise ValueError("osv_results_missing")
    findings: list[dict[str, Any]] = []
    packages_scanned = 0
    for result in results:
        packages = result.get("packages") if isinstance(result, dict) else None
        if not isinstance(packages, list):
            continue
        for package_item in packages:
            if not isinstance(package_item, dict):
                continue
            package = package_item.get("package") if isinstance(package_item.get("package"), dict) else {}
            name = str(package.get("name") or "unknown")[:300]
            version = str(package.get("version") or "unknown")[:100]
            packages_scanned += 1
            vulnerabilities = package_item.get("vulnerabilities") if isinstance(package_item.get("vulnerabilities"), list) else []
            fixed_versions: dict[str, set[str]] = {}
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    continue
                aliases = [str(vulnerability.get("id") or ""), *[str(item) for item in vulnerability.get("aliases") or []]]
                canonical = _canonical_vulnerability_id(aliases)
                fixed = fixed_versions.setdefault(canonical, set())
                for affected in vulnerability.get("affected") or []:
                    if not isinstance(affected, dict):
                        continue
                    for range_item in affected.get("ranges") or []:
                        if not isinstance(range_item, dict) or str(range_item.get("type") or "") != "ECOSYSTEM":
                            continue
                        for event in range_item.get("events") or []:
                            if isinstance(event, dict) and event.get("fixed"):
                                fixed.add(str(event["fixed"])[:100])
            groups = package_item.get("groups") if isinstance(package_item.get("groups"), list) else []
            for group in groups:
                if not isinstance(group, dict):
                    continue
                aliases = sorted({
                    str(item) for item in [*(group.get("ids") or []), *(group.get("aliases") or [])]
                    if str(item).strip()
                })
                canonical = _canonical_vulnerability_id(aliases)
                severity = _cvss_severity(group.get("max_severity"))
                normalized = {
                    "id": canonical,
                    "severity": severity,
                    "package": name,
                    "installed_version": version,
                    "aliases": aliases,
                    "fixed_versions": sorted(fixed_versions.get(canonical, set())),
                    "source": "osv-scanner",
                    "classification": "known_package_vulnerability",
                }
                normalized["evidence_sha256"] = _sha256_json(normalized)
                findings.append(normalized)
    unique = {
        (item["package"].lower(), item["installed_version"], item["id"]): item for item in findings
    }
    normalized_findings = [unique[key] for key in sorted(unique)]
    return normalized_findings, {
        "packages_scanned": packages_scanned,
        "vulnerability_count": len(normalized_findings),
        "critical": sum(1 for item in normalized_findings if item["severity"] == "critical"),
        "high": sum(1 for item in normalized_findings if item["severity"] == "high"),
        "medium": sum(1 for item in normalized_findings if item["severity"] == "medium"),
        "low": sum(1 for item in normalized_findings if item["severity"] == "low"),
    }


def _osv_input_packages(path: Path) -> set[tuple[str, str]]:
    """Return the exact package subjects presented to OSV Scanner.

    OSV Scanner v2 emits package rows for matches, not a complete inventory of
    clean inputs.  Consequently, an empty ``results`` array can be a valid
    clean result and must not be interpreted as "zero packages scanned".  The
    generated lockfile is the authoritative coverage denominator.
    """
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 5_000_000:
        raise ValueError("osv_input_missing_or_oversized")
    try:
        parsed = json.loads(path.read_text("utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise ValueError("osv_input_invalid_json") from exc
    results = parsed.get("results") if isinstance(parsed, dict) else None
    if not isinstance(results, list):
        raise ValueError("osv_input_results_missing")
    packages: set[tuple[str, str]] = set()
    for result in results:
        package_items = result.get("packages") if isinstance(result, dict) else None
        if not isinstance(package_items, list):
            raise ValueError("osv_input_packages_missing")
        for package_item in package_items:
            package = package_item.get("package") if isinstance(package_item, dict) else None
            if not isinstance(package, dict):
                raise ValueError("osv_input_package_invalid")
            name = str(package.get("name") or "").strip()
            version = str(package.get("version") or "").strip()
            ecosystem = str(package.get("ecosystem") or "").strip()
            if not name or not version or ecosystem != "PyPI":
                raise ValueError("osv_input_package_identity_incomplete")
            packages.add((_normalized_distribution_name(name), version))
    if not packages:
        raise ValueError("osv_input_has_no_packages")
    return packages


def _pip_audit_findings(parsed: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    dependencies = parsed.get("dependencies") if isinstance(parsed, dict) else None
    if not isinstance(dependencies, list):
        raise ValueError("pip_audit_dependencies_missing")
    findings: list[dict[str, Any]] = []
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            continue
        name = str(dependency.get("name") or "unknown")[:300]
        version = str(dependency.get("version") or "unknown")[:100]
        for vulnerability in dependency.get("vulns") or []:
            if not isinstance(vulnerability, dict):
                continue
            aliases = sorted({
                str(item) for item in [str(vulnerability.get("id") or ""), *(vulnerability.get("aliases") or [])]
                if str(item).strip()
            })
            normalized = {
                "id": _canonical_vulnerability_id(aliases),
                # pip-audit does not publish severity in its JSON contract.
                # Preserve that limitation rather than inventing a score; the
                # OSV/Trivy aliases are reconciled later for severity.
                "severity": "medium",
                "severity_source": "not_reported",
                "package": name,
                "installed_version": version,
                "aliases": aliases,
                "fixed_versions": sorted({str(item) for item in vulnerability.get("fix_versions") or []}),
                "source": "pip-audit",
                "classification": "known_python_package_vulnerability",
            }
            normalized["evidence_sha256"] = _sha256_json(normalized)
            findings.append(normalized)
    unique = {
        (item["package"].lower(), item["installed_version"], item["id"]): item for item in findings
    }
    normalized_findings = [unique[key] for key in sorted(unique)]
    return normalized_findings, {
        "packages_scanned": len(dependencies),
        "vulnerability_count": len(normalized_findings),
        "severity_available": False,
    }


def _safe_scanner_report_path(value: Any, subject_path: Path | None = None) -> str | None:
    """Return a bounded repository-relative path suitable for persisted reports."""
    if isinstance(value, dict):
        value = value.get("path")
    text = str(value or "").strip().replace("\\", "/")
    if not text or len(text) > 4_096:
        return None
    candidate = Path(text)
    if candidate.is_absolute():
        if subject_path is None:
            return None
        try:
            candidate = candidate.relative_to(subject_path.resolve())
        except (OSError, ValueError):
            return None
    if not candidate.parts or ".." in candidate.parts:
        return None
    normalized = candidate.as_posix()
    return normalized[:500] if normalized else None


def _safe_scanner_report_paths(
    values: list[Any], subject_path: Path | None = None,
) -> list[str]:
    paths: list[str] = []
    seen: set[str] = set()
    for value in values[:MAX_SOURCE_FILES]:
        normalized = _safe_scanner_report_path(value, subject_path)
        if normalized and normalized not in seen:
            seen.add(normalized)
            paths.append(normalized)
    return paths


def _parse_external_scanner(
    scanner: str, stdout: str, stderr: str, exit_code: int,
    subject_path: Path | None = None,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Validate each tool's output contract; exit zero alone is never PASS."""
    if scanner in {"modelscan", "semgrep", "trivy", "osv-scanner", "pip-audit"}:
        try:
            parsed = _modelscan_json_output(stdout) if scanner == "modelscan" else _json_output(stdout)
        except (ValueError, json.JSONDecodeError) as exc:
            return "INCOMPLETE" if exit_code in {0, 1} else "CRASHED", [], {"error": f"invalid_json_output:{exc}"}
        findings: list[dict[str, Any]] = []
        summary: dict[str, Any] = {"output_schema": type(parsed).__name__}
        if scanner == "modelscan":
            if not isinstance(parsed, (dict, list)):
                return "INCOMPLETE", [], {"error": "modelscan_output_shape_invalid"}
            if isinstance(parsed, dict) and not any(key in parsed for key in ("issues", "findings", "errors")):
                return "INCOMPLETE", [], {"error": "modelscan_findings_key_missing"}
            candidates = parsed if isinstance(parsed, list) else parsed.get("issues") or parsed.get("findings") or []
            if not isinstance(candidates, list):
                return "INCOMPLETE", [], {"error": "modelscan_findings_shape_invalid"}
            findings = [_modelscan_finding(item) for item in candidates[:1000]]
            summary["finding_count"] = len(candidates)
            if isinstance(parsed, dict):
                errors = parsed.get("errors") if isinstance(parsed.get("errors"), list) else []
                skipped_raw = parsed.get("skipped")
                skipped_count = (
                    len(skipped_raw) if isinstance(skipped_raw, (list, dict))
                    else int(skipped_raw) if isinstance(skipped_raw, int) and not isinstance(skipped_raw, bool)
                    else 0
                )
                summary.update({
                    "error_count": len(errors),
                    "skipped_count": skipped_count,
                })
                if errors or skipped_count:
                    return "INCOMPLETE", findings, {
                        **summary,
                        "error": "modelscan_incomplete_coverage",
                        "errors_sha256": _sha256_json(errors) if errors else None,
                    }
        elif scanner == "semgrep":
            if not isinstance(parsed, dict) or not isinstance(parsed.get("results"), list):
                return "INCOMPLETE", [], {"error": "semgrep_results_missing"}
            errors = parsed.get("errors") if isinstance(parsed.get("errors"), list) else []
            candidates = parsed["results"]
            paths = parsed.get("paths") if isinstance(parsed.get("paths"), dict) else {}
            scanned_paths = paths.get("scanned") if isinstance(paths.get("scanned"), list) else []
            skipped_paths = paths.get("skipped") if isinstance(paths.get("skipped"), list) else []
            findings = [_semgrep_finding(item) for item in candidates[:1000]]
            for finding in findings:
                normalized_path = _safe_scanner_report_path(finding.get("path"), subject_path)
                if normalized_path:
                    finding["path"] = normalized_path
                else:
                    finding.pop("path", None)
            blocking_count = sum(
                1 for item in candidates
                if isinstance(item, dict) and str((item.get("extra") or {}).get("severity") or "ERROR").upper() == "ERROR"
            )
            summary.update({
                "finding_count": len(candidates),
                "blocking_finding_count": blocking_count,
                "error_count": len(errors),
                "files_scanned": len(scanned_paths),
                "files_skipped": len(skipped_paths),
                "scanned_files": _safe_scanner_report_paths(scanned_paths, subject_path),
                "skipped_files": _safe_scanner_report_paths(skipped_paths, subject_path),
                "warning_only": bool(candidates) and blocking_count == 0,
            })
            if errors:
                return "INCOMPLETE", findings, {**summary, "errors_sha256": _sha256_json(errors)}
        elif scanner == "trivy":
            results = parsed.get("Results") if isinstance(parsed, dict) else None
            if not isinstance(results, list):
                return "INCOMPLETE", [], {"error": "trivy_results_missing"}
            counts = {"vulnerabilities": 0, "secrets": 0, "misconfigurations": 0, "licenses": 0}
            license_class_counts: dict[str, int] = {}
            normalized_licenses: list[dict[str, Any]] = []
            warning = False
            for result in results:
                if not isinstance(result, dict):
                    continue
                for key, label in (("Vulnerabilities", "vulnerabilities"), ("Secrets", "secrets"), ("Misconfigurations", "misconfigurations")):
                    items = result.get(key) if isinstance(result.get(key), list) else []
                    counts[label] += len(items)
                    for item in items[:1000 - len(findings)]:
                        severity = str(item.get("Severity") or "high").lower() if isinstance(item, dict) else "high"
                        if key == "Vulnerabilities":
                            findings.append(_trivy_vulnerability_finding(item))
                            if severity in {"medium", "low", "unknown"}:
                                warning = True
                        elif key == "Secrets" or severity in {"critical", "high"}:
                            findings.append(_external_finding(scanner, item, "critical" if severity == "critical" else "high"))
                        elif severity in {"medium", "low", "unknown"}:
                            warning = True
                license_items = result.get("Licenses") if isinstance(result.get("Licenses"), list) else []
                counts["licenses"] += len(license_items)
                target = str(result.get("Target") or "")
                for item in license_items:
                    if not isinstance(item, dict):
                        continue
                    category = str(
                        item.get("Category") or item.get("Classification") or "unknown"
                    ).strip().lower() or "unknown"
                    normalized_category = re.sub(r"[^a-z0-9]+", "_", category).strip("_") or "unknown"
                    license_class_counts[normalized_category] = license_class_counts.get(normalized_category, 0) + 1
                    name = str(
                        item.get("Name") or item.get("License") or item.get("LicenseName") or "UNKNOWN"
                    ).strip() or "UNKNOWN"
                    package = str(
                        item.get("PkgName") or item.get("Package") or item.get("PackageName") or ""
                    ).strip()
                    path = str(item.get("FilePath") or item.get("Path") or target).strip()
                    normalized = {
                        "license": name[:300],
                        "classification": normalized_category,
                        "severity": str(item.get("Severity") or "UNKNOWN").upper()[:20],
                        "package": package[:300] or None,
                        "path": Path(path).name[:300] if path else None,
                        "confidence": item.get("Confidence") if isinstance(item.get("Confidence"), (int, float)) else None,
                    }
                    normalized = {key: value for key, value in normalized.items() if value is not None}
                    normalized["evidence_sha256"] = _sha256_json(normalized)
                    if len(normalized_licenses) < 10_000:
                        normalized_licenses.append(normalized)
                    if normalized_category in {"forbidden", "restricted"}:
                        severity = "critical" if normalized_category == "forbidden" else "high"
                        findings.append({
                            "id": "trivy_license_policy_violation",
                            "severity": severity,
                            "license": name[:300],
                            "classification": normalized_category,
                            "package": package[:300] or None,
                            "path": Path(path).name[:300] if path else None,
                            "evidence_sha256": normalized["evidence_sha256"],
                        })
                    elif normalized_category in {"reciprocal", "unknown"}:
                        warning = True
            summary.update(counts)
            summary["targets_scanned"] = len(results)
            summary["license_class_counts"] = dict(sorted(license_class_counts.items()))
            summary["license_inventory"] = normalized_licenses
            summary["license_inventory_truncated"] = counts["licenses"] > len(normalized_licenses)
            summary["warning_only"] = warning and not any(
                str(item.get("severity") or "").lower() in {"critical", "high"}
                for item in findings if isinstance(item, dict)
            )
        elif scanner == "osv-scanner":
            try:
                findings, osv_summary = _osv_findings(parsed)
            except ValueError as exc:
                return "INCOMPLETE", [], {"error": str(exc)}
            summary.update(osv_summary)
            summary["warning_only"] = bool(findings) and not any(
                item.get("severity") in {"critical", "high"} for item in findings
            )
        elif scanner == "pip-audit":
            try:
                findings, pip_summary = _pip_audit_findings(parsed)
            except ValueError as exc:
                return "INCOMPLETE", [], {"error": str(exc)}
            summary.update(pip_summary)
            summary["warning_only"] = bool(findings)
        if exit_code not in {0, 1}:
            return "CRASHED", findings, {**summary, "error": (stderr or "unexpected exit code")[:1000]}
        if summary.get("warning_only"):
            return "WARNING", findings, summary
        if findings:
            return "FAIL", findings, summary
        return "PASS", [], summary

    text = f"{stdout}\n{stderr}".strip()
    if scanner == "fickling":
        output_sha256 = hashlib.sha256(text.encode()).hexdigest()
        if exit_code == 0:
            return "PASS", [], {"output_sha256": output_sha256}
        unsafe = exit_code == 1 and any(
            marker in text.lower() for marker in ("may be unsafe", "malicious pickle", "is suspicious")
        )
        if unsafe:
            return "FAIL", [_external_finding(scanner, {"output_sha256": output_sha256}, "critical")], {
                "output_sha256": output_sha256,
            }
        return "INCOMPLETE" if exit_code in {1, 2} else "CRASHED", [], {
            "error": "fickling_analysis_failed",
            "exit_code": exit_code,
            "output_sha256": output_sha256,
        }
    return _default_external_parser(stdout, stderr, exit_code)


def _configured_max_age(name: str, default: int) -> tuple[int | None, str | None]:
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError:
        return None, f"{name}_invalid"
    if value < 1 or value > 3650:
        return None, f"{name}_out_of_range"
    return value, None


def _material_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _freshness(
    *,
    updated_at: datetime | None,
    max_age_days: int | None,
    configuration_error: str | None,
    now: datetime,
) -> dict[str, Any]:
    age_seconds = (now - updated_at).total_seconds() if updated_at else None
    fresh = bool(
        updated_at
        and max_age_days is not None
        and age_seconds is not None
        and age_seconds >= -300
        and age_seconds <= max_age_days * 86400
    )
    if configuration_error:
        reason = configuration_error
    elif updated_at is None:
        reason = "timestamp_missing_or_invalid"
    elif age_seconds is not None and age_seconds < -300:
        reason = "timestamp_in_future"
    elif not fresh:
        reason = "material_stale"
    else:
        reason = None
    return {
        "fresh": fresh,
        "status": "FRESH" if fresh else "STALE",
        "updated_at": updated_at.isoformat() if updated_at else None,
        "age_days": round(max(0.0, age_seconds or 0.0) / 86400, 3) if updated_at else None,
        "max_age_days": max_age_days,
        "reason": reason,
    }


def _scanner_material_state(spec: ScannerSpec, *, now: datetime | None = None) -> dict[str, Any]:
    """Measure rules/database freshness from shipped material, never caller declarations."""
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    rule_max_age, rule_error = _configured_max_age(
        "MODEL_INTAKE_SCANNER_MAX_RULE_AGE_DAYS", DEFAULT_MAX_RULE_AGE_DAYS,
    )
    database_max_age, database_error = _configured_max_age(
        "MODEL_INTAKE_SCANNER_MAX_DATABASE_AGE_DAYS", DEFAULT_MAX_DATABASE_AGE_DAYS,
    )
    rules: dict[str, Any] | None = None
    if spec.rules_path and spec.rules_bundled:
        # File mtime of a source-tree file is checkout or copy time, not a rules date.
        path = Path(spec.rules_path)
        present = path.is_file()
        rules = {
            "present": present,
            "sha256": _hash_path(path) if present else None,
            "bundled": True,
            "fresh": present,
            "status": "FRESH" if present else "STALE",
            "updated_at": None,
            "age_days": None,
            "max_age_days": None,
            "reason": "bundled_with_release" if present else "material_missing",
        }
    elif spec.rules_path:
        path = Path(spec.rules_path)
        updated_at = None
        if path.is_file():
            try:
                updated_at = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
            except OSError:
                pass
        rules = {
            "present": path.is_file(),
            "sha256": _hash_path(path) if path.is_file() else None,
            **_freshness(
                updated_at=updated_at,
                max_age_days=rule_max_age,
                configuration_error=rule_error,
                now=current,
            ),
        }
    database: dict[str, Any] | None = None
    if spec.database_path:
        path = Path(spec.database_path)
        metadata: dict[str, Any] = {}
        if path.is_file():
            try:
                parsed = json.loads(path.read_text("utf-8"))
                metadata = parsed if isinstance(parsed, dict) else {}
            except (OSError, ValueError):
                pass
        updated_value = metadata.get("UpdatedAt") or metadata.get("updated_at")
        database = {
            "present": path.is_file(),
            "sha256": _hash_path(path) if path.is_file() else None,
            "next_update": metadata.get("NextUpdate") or metadata.get("next_update"),
            **_freshness(
                updated_at=_material_timestamp(updated_value),
                max_age_days=database_max_age,
                configuration_error=database_error,
                now=current,
            ),
        }
    required_materials = [item for item in (rules, database) if item is not None]
    return {
        "ready": all(item.get("present") is True and item.get("fresh") is True for item in required_materials),
        "rules": rules,
        "database": database,
    }


def refresh_trivy_database_at_worker_start() -> dict[str, Any]:
    """Refresh Trivy opportunistically and retain the baked database on any failure."""
    spec = next(item for item in EXTERNAL_SCANNERS if item.name == "trivy")
    before = _scanner_material_state(spec).get("database") or {}
    enabled = os.getenv("SHAKERSCAN_TRIVY_REFRESH_ON_START", "true").strip().lower() in {
        "1", "true", "yes", "on",
    }
    executable = shutil.which(spec.executable)
    status = "baked_fallback"
    error = None
    if enabled and executable:
        try:
            completed = subprocess.run(
                [
                    executable, "image", "--download-db-only", "--cache-dir",
                    str(TRIVY_CACHE_DIR), "--disable-telemetry", "--skip-version-check",
                ],
                capture_output=True,
                text=True,
                timeout=max(5, int(os.getenv("SHAKERSCAN_TRIVY_REFRESH_TIMEOUT_SECONDS", "120"))),
                check=False,
            )
            if completed.returncode == 0:
                status = "refreshed"
            else:
                error = f"trivy_exit_{completed.returncode}"
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            error = type(exc).__name__
    elif not enabled:
        status = "disabled_baked_database"
    else:
        error = "trivy_unavailable"
    after = _scanner_material_state(spec).get("database") or {}
    return {
        "status": status,
        "error": error,
        "previous_updated_at": before.get("updated_at"),
        "trivy_db_updated_at": after.get("updated_at"),
        "database_ready": bool(after.get("present") and after.get("fresh")),
    }


def run_external_scanner(spec: ScannerSpec, subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    materials = _scanner_material_state(spec)
    rules_material = materials.get("rules") if isinstance(materials.get("rules"), dict) else {}
    database_material = materials.get("database") if isinstance(materials.get("database"), dict) else {}
    material_execution = {
        "rules_sha256": rules_material.get("sha256"),
        "database_sha256": database_material.get("sha256"),
        "database_updated_at": database_material.get("updated_at"),
        "database_age_days": database_material.get("age_days"),
    }
    if not materials["ready"]:
        return _scanner_result(
            name=spec.name,
            version=None,
            status="INCOMPLETE",
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            execution={
                "error": "scanner_material_missing_or_stale",
                "required": spec.required,
                "reassessment_trigger": "scanner_data_stale",
                **material_execution,
            },
            summary={"materials": materials},
        )
    executable = shutil.which(spec.executable)
    if not executable:
        return _scanner_result(
            name=spec.name,
            version=None,
            status="UNSUPPORTED",
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            execution={
                "error": "executable_not_installed", "required": spec.required,
                **material_execution,
            },
        )
    with tempfile.TemporaryDirectory(prefix=f"model-intake-{spec.name}-") as scratch_raw:
        scratch = Path(scratch_raw)
        _prepare_unprivileged_paths(subject_path, scratch)
        env = _safe_environment(scratch)
        version = _tool_version(executable, spec.version_args, env, scratch)
        resolved_args = [
            value.replace("{subject}", str(subject_path)).replace("{scratch}", str(scratch))
            for value in spec.args
        ]
        full_license_scan = bool(
            spec.name == "trivy"
            and subject_path.is_dir()
            and subject.get("complete") is True
        )
        if full_license_scan and "--license-full" not in resolved_args:
            resolved_args.insert(-1, "--license-full")
        argv_contract_args = list(spec.args)
        if full_license_scan and "--license-full" not in argv_contract_args:
            argv_contract_args.insert(-1, "--license-full")
        argv = [
            executable,
            *resolved_args,
        ]
        stdout_path = scratch / "stdout"
        stderr_path = scratch / "stderr"
        start = time.monotonic()
        try:
            with stdout_path.open("wb") as stdout_handle, stderr_path.open("wb") as stderr_handle:
                completed = subprocess.run(
                    _bounded_command(executable, argv[1:]),
                    cwd=scratch,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_handle,
                    stderr=stderr_handle,
                    timeout=spec.timeout_seconds,
                    check=False,
                )
        except subprocess.TimeoutExpired:
            return _scanner_result(
                name=spec.name,
                version=version,
                status="TIMEOUT",
                subject=subject,
                started_at=started_at,
                finished_at=_utc_iso(),
                execution={
                    "timeout_seconds": spec.timeout_seconds, "required": spec.required,
                    **material_execution,
                },
            )
        except OSError as exc:
            return _scanner_result(
                name=spec.name,
                version=version,
                status="CRASHED",
                subject=subject,
                started_at=started_at,
                finished_at=_utc_iso(),
                execution={
                    "error": f"{type(exc).__name__}: {exc}", "required": spec.required,
                    **material_execution,
                },
            )
        stdout, stdout_truncated = _read_bounded(stdout_path)
        stderr, stderr_truncated = _read_bounded(stderr_path)
        result_path = scratch / spec.result_file if spec.result_file else None
        result_output = stdout
        result_truncated = False
        result_missing = False
        if result_path is not None:
            if result_path.is_file():
                result_output, result_truncated = _read_bounded(result_path)
            else:
                result_output = ""
                result_missing = True
        raw_digest = _output_digest(
            [stdout_path, stderr_path, *([result_path] if result_path is not None else [])]
        )
        if result_missing:
            status, findings, summary = "INCOMPLETE", [], {
                "error": "scanner_result_file_missing",
                "exit_code": completed.returncode,
                "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
            }
        elif stdout_truncated or stderr_truncated or result_truncated:
            status, findings, summary = "INCOMPLETE", [], {
                "error": "scanner_output_limit_exceeded",
                "stdout_truncated": stdout_truncated,
                "stderr_truncated": stderr_truncated,
                "result_truncated": result_truncated,
            }
        else:
            parser = spec.parser
            try:
                status, findings, summary = (
                    parser(result_output, stderr, completed.returncode)
                    if parser
                    else _parse_external_scanner(
                        spec.name, result_output, stderr, completed.returncode,
                        subject_path=subject_path,
                    )
                )
            except Exception as exc:
                status, findings, summary = "CRASHED", [], {"error": f"parser_{type(exc).__name__}: {exc}"}
        if spec.name == "osv-scanner" and status not in {"CRASHED", "INCOMPLETE"}:
            try:
                input_path = subject_path / "osv-scanner.json"
                input_packages = _osv_input_packages(input_path)
                returned_packages = int(summary.get("packages_scanned") or 0)
                unexpected_findings = [
                    item for item in findings
                    if (
                        _normalized_distribution_name(str(item.get("package") or "")),
                        str(item.get("installed_version") or ""),
                    ) not in input_packages
                ]
                summary["packages_returned_with_results"] = returned_packages
                summary["packages_scanned"] = len(input_packages)
                summary["input_sha256"] = _hash_path(input_path)
                if returned_packages > len(input_packages) or unexpected_findings:
                    status, findings, summary = "INCOMPLETE", [], {
                        **summary,
                        "error": "osv_output_subject_mismatch",
                        "unexpected_finding_count": len(unexpected_findings),
                    }
            except (OSError, TypeError, ValueError) as exc:
                status, findings, summary = "INCOMPLETE", [], {
                    **summary,
                    "error": str(exc),
                }
        return _scanner_result(
            name=spec.name,
            version=version,
            status=status,
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            findings=findings,
            execution={
                "exit_code": completed.returncode,
                "duration_ms": int((time.monotonic() - start) * 1000),
                "timeout_seconds": spec.timeout_seconds,
                "raw_result_digest": raw_digest,
                "required": spec.required,
                "argv_contract": [spec.executable, *argv_contract_args],
                "license_scan_mode": (
                    "full_repository" if full_license_scan
                    else "package_metadata" if spec.name == "trivy"
                    else None
                ),
                "adapter_kind": spec.adapter_kind,
                "applicability": spec.applicability,
                "target_scope": spec.target_scope,
                **material_execution,
            },
            summary=summary,
        )


def combine_trivy_repository_and_runtime(
    repository_result: dict[str, Any],
    runtime_result: dict[str, Any],
    subject: dict[str, Any],
) -> dict[str, Any]:
    """Compose two bounded Trivy passes into one policy-facing adapter result."""
    precedence = {
        "CRASHED": 9, "TIMEOUT": 8, "UNSUPPORTED": 7, "INCOMPLETE": 6,
        "FAIL": 5, "WARNING": 4, "REVIEW_REQUIRED": 3, "PASS": 2,
        "NOT_APPLICABLE": 1,
    }
    statuses = [
        str(repository_result.get("execution", {}).get("status") or "INCOMPLETE"),
        str(runtime_result.get("execution", {}).get("status") or "INCOMPLETE"),
    ]
    status = max(statuses, key=lambda item: precedence.get(item, 10))
    findings: list[dict[str, Any]] = []
    for scope, result in (("repository", repository_result), ("resolved_runtime", runtime_result)):
        for finding in result.get("findings") or []:
            if isinstance(finding, dict):
                findings.append({**finding, "evidence_scope": scope})
    repository_summary = repository_result.get("summary") if isinstance(repository_result.get("summary"), dict) else {}
    runtime_summary = runtime_result.get("summary") if isinstance(runtime_result.get("summary"), dict) else {}
    summary: dict[str, Any] = {
        "scopes": {
            "repository": {
                "status": statuses[0], "evidence_sha256": repository_result.get("evidence_sha256"),
                "summary": repository_summary,
            },
            "resolved_runtime": {
                "status": statuses[1], "evidence_sha256": runtime_result.get("evidence_sha256"),
                "summary": runtime_summary,
            },
        },
    }
    for key in ("vulnerabilities", "secrets", "misconfigurations", "licenses"):
        summary[key] = int(repository_summary.get(key) or 0) + int(runtime_summary.get(key) or 0)
    summary["license_inventory"] = [
        *list(repository_summary.get("license_inventory") or []),
        *list(runtime_summary.get("license_inventory") or []),
    ][:10_000]
    summary["license_inventory_truncated"] = bool(
        repository_summary.get("license_inventory_truncated")
        or runtime_summary.get("license_inventory_truncated")
        or len(list(repository_summary.get("license_inventory") or []))
        + len(list(runtime_summary.get("license_inventory") or [])) > 10_000
    )
    return _scanner_result(
        name="trivy",
        version=str(repository_result.get("scanner", {}).get("version") or runtime_result.get("scanner", {}).get("version") or "") or None,
        status=status,
        subject=subject,
        started_at=str(repository_result.get("execution", {}).get("started_at") or _utc_iso()),
        finished_at=str(runtime_result.get("execution", {}).get("finished_at") or _utc_iso()),
        findings=findings[:1000],
        coverage={"repository_pass": True, "resolved_runtime_pass": True},
        execution={
            "required": bool(repository_result.get("execution", {}).get("required")),
            "adapter_kind": "evidence_scanner",
            "applicability": "repository_and_resolved_runtime",
            "target_scope": "repository+dependency_evidence",
            "repository_result_sha256": repository_result.get("evidence_sha256"),
            "runtime_result_sha256": runtime_result.get("evidence_sha256"),
            "database_sha256": repository_result.get("execution", {}).get("database_sha256"),
            "database_updated_at": repository_result.get("execution", {}).get("database_updated_at"),
            "database_age_days": repository_result.get("execution", {}).get("database_age_days"),
        },
        summary=summary,
    )


def scanner_adapter_catalog() -> list[dict[str, Any]]:
    return [
        {
            "name": spec.name,
            "adapter_kind": spec.adapter_kind,
            "executable": spec.executable,
            "applicability": spec.applicability,
            "target_scope": spec.target_scope,
            "enabled_by_default": spec.enabled_by_default,
            "required_profiles": list(spec.required_profiles),
            "rules_path": spec.rules_path,
            "rules_bundled": spec.rules_bundled,
            "database_path": spec.database_path,
        }
        for spec in EXTERNAL_SCANNERS
    ]


def scanner_adapter_readiness() -> dict[str, Any]:
    """Return content-free runtime readiness for operators and policy diagnostics."""
    self_test_checks: dict[str, dict[str, Any]] = {}
    self_test_path = Path(ADAPTER_SELF_TEST_PATH)
    self_test_receipt: dict[str, Any] | None = None
    if self_test_path.is_file():
        try:
            parsed_receipt = json.loads(self_test_path.read_text("utf-8"))
            if isinstance(parsed_receipt, dict):
                self_test_receipt = parsed_receipt
                self_test_checks = {
                    str(item.get("name")): item
                    for item in parsed_receipt.get("checks") or []
                    if isinstance(item, dict) and item.get("name")
                }
        except (OSError, ValueError):
            self_test_receipt = {"status": "INVALID"}
    adapters: list[dict[str, Any]] = []
    for spec in EXTERNAL_SCANNERS:
        executable = shutil.which(spec.executable)
        materials = _scanner_material_state(spec)
        rules = materials["rules"]
        database = materials["database"]
        version = None
        if executable:
            with tempfile.TemporaryDirectory(prefix=f"model-intake-readiness-{spec.name}-") as scratch_raw:
                scratch = Path(scratch_raw)
                _prepare_unprivileged_scratch(scratch)
                version = _tool_version(executable, spec.version_args, _safe_environment(scratch), scratch)
        self_test = self_test_checks.get(spec.name)
        self_test_required = spec.enabled_by_default or bool(spec.required_profiles)
        ready = bool(
            executable
            and materials["ready"]
            and (not self_test_required or (self_test and self_test.get("passed") is True))
        )
        adapters.append({
            **next(item for item in scanner_adapter_catalog() if item["name"] == spec.name),
            "ready": ready,
            "installed": bool(executable),
            "version": version,
            "rules_sha256": rules.get("sha256") if rules else None,
            "rules": rules,
            "database": database,
            "last_self_test": self_test,
            "status": "READY" if ready else "UNAVAILABLE",
        })
    required = [item for item in adapters if item["required_profiles"]]
    return {
        "schema_version": "model-intake-adapter-readiness/v1",
        "status": "READY" if all(item["ready"] for item in required) else "DEGRADED",
        "required_ready": sum(1 for item in required if item["ready"]),
        "required_total": len(required),
        "reassessment_required": any(
            not item.get("ready")
            and (
                (item.get("rules") and not item["rules"].get("fresh"))
                or (item.get("database") and not item["database"].get("fresh"))
            )
            for item in required
        ),
        "reassessment_trigger": "scanner_data_stale",
        "self_test": {
            "status": (self_test_receipt or {}).get("status") or "MISSING",
            "tested_at": (self_test_receipt or {}).get("tested_at"),
            "receipt_sha256": (self_test_receipt or {}).get("receipt_sha256"),
        },
        "adapters": adapters,
    }


DANGEROUS_PICKLE_GLOBALS = {
    "builtins.__import__", "builtins.compile", "builtins.eval", "builtins.exec", "builtins.open",
    "importlib.import_module", "nt.system", "os.popen", "os.system", "posix.system",
    "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen",
    "subprocess.run",
}
DANGEROUS_PICKLE_MODULE_PREFIXES = (
    "importlib", "multiprocessing", "nt", "os", "pathlib", "posix", "requests", "shutil",
    "socket", "subprocess", "urllib",
)
EXPECTED_PICKLE_GLOBALS = {
    "builtins.bytearray", "builtins.complex", "builtins.frozenset", "builtins.set",
    "builtins.slice", "collections.OrderedDict", "copyreg._reconstructor",
    "numpy.core.multiarray._reconstruct", "numpy.dtype", "numpy.ndarray",
    "torch._utils._rebuild_device_tensor_from_numpy", "torch._utils._rebuild_parameter",
    "torch._utils._rebuild_parameter_with_state", "torch._utils._rebuild_qtensor",
    "torch._utils._rebuild_sparse_tensor", "torch._utils._rebuild_tensor",
    "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_tensor_v3",
}
EXPECTED_PICKLE_GLOBAL_PREFIXES = (
    "torch.BFloat16Storage", "torch.BoolStorage", "torch.ByteStorage", "torch.CharStorage",
    "torch.ComplexDoubleStorage", "torch.ComplexFloatStorage", "torch.DoubleStorage",
    "torch.FloatStorage", "torch.HalfStorage", "torch.IntStorage", "torch.LongStorage",
    "torch.QInt32Storage", "torch.QInt8Storage", "torch.QUInt4x2Storage",
    "torch.QUInt8Storage", "torch.ShortStorage",
)
PICKLE_UNRESOLVED_GLOBAL_OPCODES = {"INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "EXT1", "EXT2", "EXT4"}


def _normalize_pickle_global(argument: Any) -> str:
    parts = str(argument or "").replace("\n", " ").split()
    return f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else str(argument or "").strip()


def _pickle_global_classification(global_name: str) -> str:
    if global_name in DANGEROUS_PICKLE_GLOBALS:
        return "dangerous"
    module = global_name.rsplit(".", 1)[0] if "." in global_name else global_name
    if any(module == prefix or module.startswith(f"{prefix}.") for prefix in DANGEROUS_PICKLE_MODULE_PREFIXES):
        return "dangerous"
    if global_name in EXPECTED_PICKLE_GLOBALS or global_name in EXPECTED_PICKLE_GLOBAL_PREFIXES:
        return "expected_framework"
    return "review"


def _pickle_streams(path: Path) -> tuple[list[tuple[str, bytes]], int]:
    if zipfile.is_zipfile(path):
        streams: list[tuple[str, bytes]] = []
        with zipfile.ZipFile(path) as archive:
            candidates = [
                info for info in archive.infolist()
                if info.filename.lower().endswith((".pkl", ".pickle", "data.pkl"))
            ]
            for info in candidates[:MAX_PICKLE_ARCHIVE_MEMBERS]:
                name = info.filename
                if info.file_size > MAX_PICKLE_MEMBER_BYTES:
                    continue
                streams.append((name, archive.read(info)))
        return streams, len(candidates)
    if path.suffix.lower() in {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib"}:
        if path.stat().st_size > MAX_PICKLE_MEMBER_BYTES:
            return [], 1
        return [(path.name, path.read_bytes())], 1
    return [], 0


def run_builtin_pickle_scan(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    inventory_truncated = False
    if subject_path.is_dir():
        files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
        streams = []
        discovered = 0
        for path in files:
            path_streams, path_discovered = _pickle_streams(path)
            relative = path.relative_to(subject_path).as_posix()
            streams.extend((f"{relative}!/{name}" if name != path.name else relative, raw) for name, raw in path_streams)
            discovered += path_discovered
    else:
        streams, discovered = _pickle_streams(subject_path)
        files_discovered = 1
    if discovered == 0:
        return _scanner_result(
            name="python-pickletools",
            version=None,
            status="INCOMPLETE" if inventory_truncated else "NOT_APPLICABLE",
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            coverage={
                "files_discovered": files_discovered,
                "files_enumerated": min(files_discovered, MAX_SUBJECT_FILES),
                "inventory_truncated": inventory_truncated,
                "pickle_streams_discovered": 0,
                "pickle_streams_analyzed": 0,
            },
            execution={"required": True},
        )
    findings: list[dict[str, Any]] = []
    analyzed = 0
    parse_errors: list[dict[str, str]] = []
    for name, raw in streams:
        try:
            dangerous_globals: list[dict[str, Any]] = []
            review_globals: list[dict[str, Any]] = []
            expected_globals: list[str] = []
            unresolved_globals: list[dict[str, Any]] = []
            executable_constructs: dict[str, int] = {}
            recent_strings: list[str] = []
            for opcode, argument, position in pickletools.genops(raw):
                if opcode.name in {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"}:
                    recent_strings.append(str(argument))
                    recent_strings = recent_strings[-2:]
                global_name = ""
                if opcode.name == "GLOBAL":
                    global_name = _normalize_pickle_global(argument)
                elif opcode.name == "STACK_GLOBAL":
                    if len(recent_strings) >= 2:
                        global_name = f"{recent_strings[-2]}.{recent_strings[-1]}"
                    else:
                        unresolved_globals.append({"opcode": opcode.name, "position": position})
                if global_name:
                    item = {"global": global_name[:300], "opcode": opcode.name, "position": position}
                    classification = _pickle_global_classification(global_name)
                    if classification == "dangerous":
                        dangerous_globals.append(item)
                    elif classification == "expected_framework":
                        expected_globals.append(global_name)
                    else:
                        review_globals.append(item)
                if opcode.name in {"REDUCE", "PERSID", "BINPERSID", *PICKLE_UNRESOLVED_GLOBAL_OPCODES}:
                    executable_constructs[opcode.name] = executable_constructs.get(opcode.name, 0) + 1
                if opcode.name in PICKLE_UNRESOLVED_GLOBAL_OPCODES:
                    unresolved_globals.append({"opcode": opcode.name, "position": position})
            analyzed += 1
            if dangerous_globals:
                findings.append({
                    "id": "dangerous_pickle_global",
                    "severity": "critical",
                    "path": name,
                    "classification": "proven_dangerous_callable",
                    "globals": dangerous_globals[:100],
                })
            if unresolved_globals:
                findings.append({
                    "id": "unresolved_pickle_callable",
                    "severity": "high",
                    "path": name,
                    "classification": "indeterminate_callable",
                    "opcodes": unresolved_globals[:100],
                })
            if review_globals:
                findings.append({
                    "id": "unrecognized_pickle_global",
                    "severity": "medium",
                    "path": name,
                    "classification": "manual_review_required",
                    "globals": review_globals[:100],
                })
            if not dangerous_globals and not unresolved_globals and not review_globals:
                expected_globals = sorted(set(expected_globals))
            else:
                expected_globals = sorted(set(expected_globals))[:100]
            # Per-stream detail stays content-free while making an ordinary
            # framework pickle distinguishable from a proven exploit primitive.
            if expected_globals or executable_constructs:
                findings.append({
                    "id": "pickle_execution_capability",
                    "severity": "info",
                    "path": name,
                    "classification": "expected_framework_pickle" if expected_globals and not (dangerous_globals or unresolved_globals or review_globals) else "mixed",
                    "expected_globals": expected_globals[:100],
                    "executable_constructs": executable_constructs,
                })
        except Exception as exc:
            parse_errors.append({"path": name, "error": f"{type(exc).__name__}: {exc}"})
    blocking_findings = [item for item in findings if item.get("severity") in {"critical", "high"}]
    review_findings = [item for item in findings if item.get("severity") == "medium"]
    if analyzed < discovered or parse_errors or inventory_truncated:
        status = "INCOMPLETE"
    elif blocking_findings:
        status = "FAIL"
    elif review_findings:
        status = "WARNING"
    else:
        status = "PASS"
    return _scanner_result(
        name="python-pickletools",
        version=None,
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings,
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": min(files_discovered, MAX_SUBJECT_FILES),
            "inventory_truncated": inventory_truncated,
            "pickle_streams_discovered": discovered,
            "pickle_streams_analyzed": analyzed,
        },
        execution={"required": True},
        summary={
            "parse_errors": parse_errors[:20],
            "semantic_classification": (
                "dangerous_callable_detected" if any(item.get("severity") == "critical" for item in findings)
                else "indeterminate_callable" if blocking_findings
                else "manual_review_required" if review_findings
                else "expected_framework_pickle"
            ),
            "capability_only": not blocking_findings and not review_findings,
        },
    )


DANGEROUS_CALL_NAMES = {
    "eval", "exec", "compile", "__import__", "os.system", "os.popen",
    "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
    "pickle.load", "pickle.loads", "torch.load", "requests.get", "requests.post",
    "urllib.request.urlopen", "socket.socket",
}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def run_builtin_source_scan(snapshot_root: Path | None, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    if not snapshot_root or not snapshot_root.is_dir():
        return _scanner_result(
            name="python-ast-security",
            version=None,
            status="NOT_APPLICABLE",
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            coverage={"python_files_discovered": 0, "python_files_analyzed": 0},
            execution={"required": True},
        )
    all_paths = sorted(snapshot_root.rglob("*.py"))
    paths = all_paths[:MAX_SOURCE_FILES]
    findings: list[dict[str, Any]] = []
    analyzed = 0
    incomplete = len(all_paths) > len(paths)
    for path in paths:
        relative = path.relative_to(snapshot_root).as_posix()
        if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            findings.append({"id": "source_file_too_large", "severity": "high", "path": relative})
            incomplete = True
            continue
        try:
            tree = ast.parse(path.read_text("utf-8", errors="replace"), filename=relative)
        except (OSError, SyntaxError) as exc:
            findings.append({"id": "source_parse_failed", "severity": "high", "path": relative, "error": str(exc)[:500]})
            incomplete = True
            continue
        analyzed += 1
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            call = _call_name(node.func)
            if call in DANGEROUS_CALL_NAMES:
                findings.append({
                    "id": "dangerous_python_call",
                    "severity": "high" if call != "torch.load" else "medium",
                    "path": relative,
                    "line": getattr(node, "lineno", None),
                    "call": call,
                })
    status = "INCOMPLETE" if incomplete else "WARNING" if findings else "PASS"
    return _scanner_result(
        name="python-ast-security",
        version=None,
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings[:1000],
        coverage={
            "python_files_discovered": len(all_paths),
            "python_files_enumerated": len(paths),
            "python_files_analyzed": analyzed,
            "inventory_truncated": len(all_paths) > len(paths),
        },
        execution={"required": True},
    )


def _subject_file_inventory(subject_path: Path, *, limit: int | None = None) -> tuple[list[Path], int, bool]:
    if subject_path.is_file():
        return [subject_path], 1, False
    limit = MAX_SUBJECT_FILES if limit is None else limit
    all_files = [path for path in sorted(subject_path.rglob("*")) if path.is_file()]
    return all_files[:limit], len(all_files), len(all_files) > limit


def _hash_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


SECRET_RULES = {
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github_token": re.compile(rb"\bgh(?:p|o|u|s|r)_[A-Za-z0-9]{30,255}\b"),
    "generic_secret_assignment": re.compile(
        rb"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_./+\-=]{16,}"
    ),
}
SECRET_RULESET_SHA256 = _sha256_json(sorted(SECRET_RULES))
SECRET_TEXT_EXTENSIONS = {
    ".cfg", ".conf", ".ini", ".json", ".md", ".py", ".rst", ".sh",
    ".toml", ".txt", ".yaml", ".yml", ".ps1", ".xml",
}
OPAQUE_MODEL_EXTENSIONS = {
    ".bin", ".ckpt", ".gguf", ".joblib", ".mar", ".onnx", ".pickle",
    ".pkl", ".pt", ".pth", ".safetensors", ".tflite",
}


def _stream_secret_matches(path: Path) -> list[tuple[str, int, bytes]]:
    """Scan arbitrary-size text files with bounded memory and boundary overlap."""
    matches: list[tuple[str, int, bytes]] = []
    carry = b""
    offset = 0
    overlap = 4096
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            window = carry + chunk
            window_offset = offset - len(carry)
            for rule_id, pattern in SECRET_RULES.items():
                remaining = 20 - sum(1 for existing, _, _ in matches if existing == rule_id)
                if remaining <= 0:
                    continue
                for match in pattern.finditer(window):
                    absolute = window_offset + match.start()
                    # Matches wholly inside carry were already reported.
                    if match.end() <= len(carry):
                        continue
                    matches.append((rule_id, absolute, match.group(0)))
                    remaining -= 1
                    if remaining == 0:
                        break
            offset += len(chunk)
            carry = window[-overlap:]
    return matches


def run_builtin_secret_scan(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
    findings: list[dict[str, Any]] = []
    analyzed = 0
    streamed_large = 0
    excluded_by_type = 0
    root = subject_path if subject_path.is_dir() else subject_path.parent
    for path in files:
        extension = path.suffix.lower()
        if extension in OPAQUE_MODEL_EXTENSIONS:
            excluded_by_type += 1
            continue
        if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            if extension in SECRET_TEXT_EXTENSIONS or path.name.lower().startswith(("license", "readme", "requirements")):
                streamed_large += 1
            else:
                excluded_by_type += 1
                continue
        with path.open("rb") as handle:
            prefix = handle.read(4096)
        if b"\0" in prefix and extension not in SECRET_TEXT_EXTENSIONS:
            excluded_by_type += 1
            continue
        analyzed += 1
        for rule_id, match_offset, value in _stream_secret_matches(path):
            findings.append({
                "id": rule_id,
                "severity": "critical" if rule_id == "private_key" else "high",
                "path": path.relative_to(root).as_posix(),
                "offset": match_offset,
                "match_sha256": hashlib.sha256(value).hexdigest(),
                "match_length": len(value),
            })
    status = "INCOMPLETE" if inventory_truncated else "FAIL" if findings else "PASS"
    return _scanner_result(
        name="shakerscan-secret-rules",
        version="1",
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings[:1000],
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": len(files),
            "files_analyzed": analyzed,
            "files_skipped_large": 0,
            "files_streamed_large": streamed_large,
            "files_excluded_by_type": excluded_by_type,
            "inventory_truncated": inventory_truncated,
        },
        execution={"required": True, "rules_sha256": SECRET_RULESET_SHA256},
    )


MALWARE_MARKERS = {
    "eicar_test_file": b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
    "shell_download_execute": b"curl | sh",
    "powershell_encoded_command": b"powershell -enc",
    "python_reverse_shell": b"socket.socket();os.dup2",
}
MALWARE_RULESET_SHA256 = _sha256_json({key: value.hex() for key, value in MALWARE_MARKERS.items()})


def _stream_marker_matches(path: Path, markers: dict[str, bytes]) -> set[str]:
    matches: set[str] = set()
    lowered_markers = {key: value.lower() for key, value in markers.items()}
    overlap = max((len(value) for value in lowered_markers.values()), default=1) - 1
    carry = b""
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            window = (carry + chunk).lower()
            for rule_id, marker in lowered_markers.items():
                if rule_id not in matches and marker in window:
                    matches.add(rule_id)
            carry = window[-overlap:] if overlap > 0 else b""
    return matches


def run_builtin_malware_scan(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
    findings: list[dict[str, Any]] = []
    analyzed = 0
    root = subject_path if subject_path.is_dir() else subject_path.parent
    for path in files:
        analyzed += 1
        for rule_id in sorted(_stream_marker_matches(path, MALWARE_MARKERS)):
            findings.append({
                "id": rule_id,
                "severity": "critical" if rule_id == "eicar_test_file" else "high",
                "path": path.relative_to(root).as_posix(),
                "file_sha256": _hash_path(path),
            })
    status = "INCOMPLETE" if inventory_truncated else "FAIL" if findings else "PASS"
    return _scanner_result(
        name="shakerscan-malware-rules",
        version="1",
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings[:1000],
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": len(files),
            "files_analyzed": analyzed,
            "inventory_truncated": inventory_truncated,
        },
        execution={"required": True, "rules_sha256": MALWARE_RULESET_SHA256},
    )


DEPENDENCY_FILES = {
    # Python
    "pyproject.toml", "poetry.lock", "pipfile.lock", "setup.cfg",
    "environment.yml", "environment.yaml", "conda.yaml", "conda.yml",
    # JavaScript
    "package.json", "package-lock.json", "yarn.lock",
}
# requirements.txt, requirements-dev.txt, requirements/train.txt, ...
DEPENDENCY_FILE_PATTERNS = (re.compile(r"^requirements[\w.-]*\.txt$", re.IGNORECASE),)
MAX_DEPENDENCY_FILE_BYTES = 4_000_000
# PEP 508: name, optional extras, then the specifiers we can pin from.
_PEP508 = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)$"
)
_EXACT_SPEC = re.compile(r"^\s*===?\s*(?P<version>[^\s;,]+)")


def _is_dependency_file(name: str) -> bool:
    lowered = name.lower()
    return lowered in DEPENDENCY_FILES or any(
        pattern.match(lowered) for pattern in DEPENDENCY_FILE_PATTERNS
    )


def _component(ecosystem: str, name: str, version: str) -> dict[str, Any]:
    clean_name = str(name).strip()
    clean_version = str(version).strip().lstrip("=v")
    return {
        "type": "library",
        "name": clean_name,
        "version": clean_version,
        "purl": f"pkg:{ecosystem}/{clean_name}@{clean_version}",
    }


def _pep508(requirement: str, ecosystem: str = "pypi") -> tuple[dict[str, Any] | None, str | None]:
    """Split one PEP 508 requirement into a pinned component or an unpinned note."""
    text = requirement.split("#", 1)[0].split(";", 1)[0].strip()
    if not text or text.startswith("-"):
        return None, None
    match = _PEP508.match(text)
    if not match:
        return None, text[:300]
    exact = _EXACT_SPEC.match(match.group("spec") or "")
    if not exact:
        return None, text[:300]
    return _component(ecosystem, match.group("name"), exact.group("version")), None


def _parse_requirements(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        component, note = _pep508(line)
        if component:
            components.append(component)
        elif note:
            unpinned.append(note)
    return components, unpinned


def _parse_pyproject(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """PEP 621 dependencies plus Poetry's table, without executing anything."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], ["pyproject.toml:parse_error"]
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    for requirement in project.get("dependencies") or []:
        component, note = _pep508(str(requirement))
        if component:
            components.append(component)
        elif note:
            unpinned.append(note)
    optional = project.get("optional-dependencies")
    for group in (optional.values() if isinstance(optional, dict) else []):
        for requirement in group if isinstance(group, list) else []:
            component, note = _pep508(str(requirement))
            if component:
                components.append(component)
            elif note:
                unpinned.append(note)
    poetry = (
        data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    )
    for name, constraint in (poetry.get("dependencies") or {}).items():
        if str(name).lower() == "python":
            continue
        # Poetry pins as "1.2.3" or {version = "1.2.3"}; carets and tildes are ranges.
        raw = constraint.get("version") if isinstance(constraint, dict) else constraint
        version = str(raw or "").strip()
        if re.fullmatch(r"={0,2}\s*\d[\w.+-]*", version):
            components.append(_component("pypi", str(name), version))
        else:
            unpinned.append(f"{name} {version or 'unspecified'}"[:300])
    return components, unpinned


def _parse_poetry_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return [], ["poetry.lock:parse_error"]
    packages = data.get("package") if isinstance(data.get("package"), list) else []
    return [
        _component("pypi", str(item["name"]), str(item["version"]))
        for item in packages
        if isinstance(item, dict) and item.get("name") and item.get("version")
    ], []


def _parse_pipfile_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], ["Pipfile.lock:parse_error"]
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    for section in ("default", "develop"):
        entries = data.get(section) if isinstance(data.get(section), dict) else {}
        for name, value in entries.items():
            version = str((value or {}).get("version") or "") if isinstance(value, dict) else ""
            if version.startswith("=="):
                components.append(_component("pypi", str(name), version[2:]))
            else:
                unpinned.append(f"{name} {version or 'unspecified'}"[:300])
    return components, unpinned


def _parse_setup_cfg(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return [], ["setup.cfg:parse_error"]
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    if not parser.has_option("options", "install_requires"):
        return [], []
    for line in parser.get("options", "install_requires").splitlines():
        component, note = _pep508(line.strip())
        if component:
            components.append(component)
        elif note:
            unpinned.append(note)
    return components, unpinned


def _parse_conda_environment(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """conda dependencies, including the nested pip: block."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return [], ["conda-environment:parse_error"]
    if not isinstance(data, dict):
        return [], []
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    for entry in data.get("dependencies") or []:
        if isinstance(entry, dict):
            for requirement in entry.get("pip") or []:
                component, note = _pep508(str(requirement))
                if component:
                    components.append(component)
                elif note:
                    unpinned.append(note)
            continue
        # conda pins with a single "=", e.g. numpy=1.26.4
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*([\w.+!-]+)", str(entry).strip())
        if match:
            components.append(_component("conda", match.group(1), match.group(2)))
        elif str(entry).strip():
            unpinned.append(str(entry).strip()[:300])
    return components, unpinned


def _parse_package_json(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], ["package.json:parse_error"]
    components: list[dict[str, Any]] = []
    unpinned: list[str] = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        entries = data.get(section) if isinstance(data.get(section), dict) else {}
        for name, raw in entries.items():
            version = str(raw or "").strip()
            # A manifest range is not a pin; the lockfile is what pins it.
            if re.fullmatch(r"\d[\w.+-]*", version):
                components.append(_component("npm", str(name), version))
            else:
                unpinned.append(f"{name} {version or 'unspecified'}"[:300])
    return components, unpinned


def _parse_package_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [], ["package-lock.json:parse_error"]
    components: list[dict[str, Any]] = []
    packages = payload.get("packages") if isinstance(payload, dict) else {}
    for package_path, value in (packages.items() if isinstance(packages, dict) else []):
        if not package_path or not isinstance(value, dict):
            continue
        name = str(value.get("name") or Path(package_path).name)
        version = str(value.get("version") or "")
        if name and version:
            components.append(_component("npm", name, version))
    legacy = payload.get("dependencies") if isinstance(payload, dict) else {}
    for name, value in (legacy.items() if isinstance(legacy, dict) else []):
        if isinstance(value, dict) and value.get("version"):
            components.append(_component("npm", str(name), str(value["version"])))
    return components, []


def _parse_yarn_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Yarn v1 lockfiles are not YAML; pair each entry header with its version."""
    components: list[dict[str, Any]] = []
    pending: str | None = None
    for raw_line in text.splitlines():
        if raw_line.startswith("#") or not raw_line.strip():
            continue
        if not raw_line.startswith(" "):
            header = raw_line.split(",")[0].strip().strip('":').strip()
            at = header.rfind("@")
            pending = header[:at] if at > 0 else header or None
            continue
        match = re.match(r'\s+version\s+"?([\w.+-]+)"?', raw_line)
        if match and pending:
            components.append(_component("npm", pending, match.group(1)))
            pending = None
    return components, []


_DEPENDENCY_PARSERS: tuple[tuple[Callable[[str], bool], Callable[[str], tuple[list[dict[str, Any]], list[str]]]], ...] = (
    (lambda name: bool(DEPENDENCY_FILE_PATTERNS[0].match(name)), _parse_requirements),
    (lambda name: name == "pyproject.toml", _parse_pyproject),
    (lambda name: name == "poetry.lock", _parse_poetry_lock),
    (lambda name: name == "pipfile.lock", _parse_pipfile_lock),
    (lambda name: name == "setup.cfg", _parse_setup_cfg),
    (lambda name: name in {"environment.yml", "environment.yaml", "conda.yaml", "conda.yml"}, _parse_conda_environment),
    (lambda name: name == "package-lock.json", _parse_package_lock),
    (lambda name: name == "package.json", _parse_package_json),
    (lambda name: name == "yarn.lock", _parse_yarn_lock),
)


def _requirement_components(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Read one dependency manifest. Never executes it; oversized files are skipped."""
    name = path.name.lower()
    try:
        if path.stat().st_size > MAX_DEPENDENCY_FILE_BYTES:
            return [], [f"{path.name}:file_too_large"]
        text = path.read_text("utf-8", errors="replace")
    except OSError:
        return [], [f"{path.name}:unreadable"]
    for matches, parser in _DEPENDENCY_PARSERS:
        if matches(name):
            return parser(text)
    return [], []


def _normalized_distribution_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", str(value).strip()).lower()


def _runtime_lock_path() -> Path:
    configured = Path(DEFAULT_RUNTIME_PROFILE_LOCK)
    if configured.is_file():
        return configured
    # Source-checkout fallback. The release image copies this same reviewed
    # lock to DEFAULT_RUNTIME_PROFILE_LOCK, so tests and production use one
    # dependency identity rather than separate hand-maintained inventories.
    return Path(__file__).resolve().parents[2] / "runner" / "guest" / "requirements.lock"


def _direct_url_version(name: str, url: str) -> str | None:
    filename = urllib.parse.unquote(Path(urllib.parse.urlsplit(url).path).name)
    match = re.match(rf"{re.escape(name)}-(?P<version>.+?)-(?:cp|py)\d", filename, re.IGNORECASE)
    return match.group("version") if match else None


def _parse_runtime_profile_lock(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse the reviewed pip-compile lock without invoking Python packaging."""
    try:
        lines = path.read_text("utf-8").splitlines()
    except OSError as exc:
        return [], [f"runtime_lock_unreadable:{type(exc).__name__}"]
    components: list[dict[str, Any]] = []
    errors: list[str] = []
    current: dict[str, Any] | None = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        hash_match = re.match(r"--hash=sha256:([0-9a-f]{64})", stripped.rstrip(" \\"))
        if hash_match and current is not None:
            current.setdefault("hashes", []).append({"alg": "SHA-256", "content": hash_match.group(1)})
            continue
        if raw[:1].isspace():
            continue
        requirement = stripped.rstrip(" \\")
        direct = re.match(r"(?P<name>[A-Za-z0-9._-]+)\s+@\s+(?P<url>\S+)", requirement)
        exact = re.match(r"(?P<name>[A-Za-z0-9._-]+)==(?P<version>[^\s;]+)", requirement)
        if direct:
            name = direct.group("name")
            version = _direct_url_version(name, direct.group("url"))
            if not version:
                errors.append(f"runtime_lock_direct_url_version_unknown:{name}")
                current = None
                continue
            current = _component("pypi", name, version)
            current["source"] = "hash_locked_direct_wheel"
            current["advisory_version"] = version.split("+", 1)[0]
            current["download_url_sha256"] = urllib.parse.parse_qs(
                urllib.parse.urlsplit(direct.group("url")).fragment
            ).get("sha256", [None])[0]
            components.append(current)
        elif exact:
            current = _component("pypi", exact.group("name"), exact.group("version"))
            current["source"] = "hash_locked_runtime_profile"
            current["advisory_version"] = str(exact.group("version")).split("+", 1)[0]
            components.append(current)
        else:
            errors.append(f"runtime_lock_entry_unparsed:{requirement[:120]}")
            current = None
    unique = {
        _normalized_distribution_name(str(item["name"])): item
        for item in components if item.get("name") and item.get("version")
    }
    return [unique[key] for key in sorted(unique)], errors


def _local_python_modules(root: Path) -> set[str]:
    modules: set[str] = set()
    for path in root.rglob("*.py"):
        modules.add(path.stem)
        try:
            relative = path.relative_to(root)
        except ValueError:
            continue
        if relative.parts:
            modules.add(relative.parts[0])
    return modules


def _imports_from_python(text: str, source: str, *, required: bool) -> tuple[list[dict[str, Any]], str | None]:
    try:
        tree = ast.parse(text, filename=source)
    except SyntaxError as exc:
        return [], f"{source}:{exc.lineno or 0}:parse_error"
    imports: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                continue
            names = [node.module] if node.module else []
        else:
            continue
        for name in names:
            top_level = str(name or "").split(".", 1)[0].strip()
            if top_level:
                imports.append({
                    "import_name": top_level,
                    "source": source,
                    "line": int(getattr(node, "lineno", 0) or 0),
                    "required_for_fixed_loader": required,
                    "evidence_class": "repository_code" if required else "model_card_example",
                })
    return imports, None


def _model_card_python_blocks(path: Path) -> list[tuple[str, int]]:
    try:
        if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
            return []
        text = path.read_text("utf-8", errors="replace")
    except OSError:
        return []
    blocks: list[tuple[str, int]] = []
    for index, match in enumerate(re.finditer(r"```(?:python|py)\s*\n(.*?)```", text, re.IGNORECASE | re.DOTALL), 1):
        blocks.append((match.group(1), index))
    return blocks


def materialize_runtime_dependency_evidence(
    snapshot_root: Path,
    output_root: Path,
    subject: dict[str, Any],
) -> tuple[dict[str, Any], Path]:
    """Create immutable, scan-local dependency evidence for the fixed loader.

    Nothing is written into the acquired repository. The generated inputs are
    derived from the pinned snapshot and ShakerScan's reviewed Firecracker
    lock, and their digests are retained in the scanner receipt.
    """
    started_at = _utc_iso()
    root = snapshot_root.resolve(strict=True)
    output = output_root.resolve()
    output.mkdir(parents=True, exist_ok=False)
    lock_path = _runtime_lock_path()
    components, lock_errors = _parse_runtime_profile_lock(lock_path)
    by_name = {_normalized_distribution_name(str(item["name"])): item for item in components}
    local_modules = _local_python_modules(root)
    import_evidence: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    python_paths = sorted(root.rglob("*.py"))[:MAX_SOURCE_FILES]
    all_python_count = sum(1 for _ in root.rglob("*.py"))
    for path in python_paths:
        relative = path.relative_to(root).as_posix()
        try:
            if path.stat().st_size > MAX_SOURCE_FILE_BYTES:
                parse_errors.append(f"{relative}:file_too_large")
                continue
            parsed, error = _imports_from_python(
                path.read_text("utf-8", errors="replace"), relative, required=True,
            )
        except OSError as exc:
            parsed, error = [], f"{relative}:{type(exc).__name__}"
        import_evidence.extend(parsed)
        if error:
            parse_errors.append(error)
    for card_name in ("README.md", "MODEL_CARD.md", "model-card.md"):
        card = root / card_name
        if not card.is_file():
            continue
        for block, index in _model_card_python_blocks(card):
            parsed, _ = _imports_from_python(block, f"{card_name}#python-{index}", required=False)
            import_evidence.extend(parsed)

    stdlib = {name.lower() for name in getattr(sys, "stdlib_module_names", set())}
    grouped: dict[tuple[str, bool], dict[str, Any]] = {}
    for evidence in import_evidence:
        import_name = str(evidence["import_name"])
        lowered = import_name.lower()
        if lowered in stdlib or import_name in local_modules or lowered in {item.lower() for item in local_modules}:
            continue
        required = bool(evidence["required_for_fixed_loader"])
        key = (lowered, required)
        item = grouped.setdefault(key, {
            "import_name": import_name,
            "required_for_fixed_loader": required,
            "evidence_class": evidence["evidence_class"],
            "sources": [],
        })
        if len(item["sources"]) < 50:
            item["sources"].append({"path": evidence["source"], "line": evidence["line"]})

    inferred: list[dict[str, Any]] = []
    unresolved_required: list[str] = []
    unresolved_optional: list[str] = []
    for (_, required), item in sorted(grouped.items()):
        import_name = str(item["import_name"])
        distribution = IMPORT_DISTRIBUTION_NAMES.get(import_name.lower())
        candidates = [distribution] if distribution else [import_name, import_name.replace("_", "-")]
        resolved = next(
            (by_name[_normalized_distribution_name(candidate)] for candidate in candidates if candidate and _normalized_distribution_name(candidate) in by_name),
            None,
        )
        item["distribution"] = str(resolved["name"]) if resolved else distribution
        item["resolution_status"] = "RESOLVED" if resolved else "UNRESOLVED"
        item["version"] = str(resolved["version"]) if resolved else None
        item["purl"] = str(resolved["purl"]) if resolved else None
        inferred.append(item)
        if not resolved:
            (unresolved_required if required else unresolved_optional).append(import_name)

    requirements = "".join(
        f"{item['name']}=={item.get('advisory_version') or item['version']}\n" for item in components
    )
    requirements_path = output / "requirements.txt"
    requirements_path.write_text(requirements, encoding="utf-8")
    osv_path = output / "osv-scanner.json"
    osv_path.write_text(json.dumps({
        "results": [{
            "source": {"path": RUNTIME_PROFILE_ID, "type": "shakerscan-runtime-profile"},
            "packages": [{
                "package": {
                    "name": str(item["name"]),
                    "version": str(item.get("advisory_version") or item["version"]),
                    "ecosystem": "PyPI",
                }
            } for item in components],
        }],
    }, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    inventory = {
        "schema_version": "model-intake-runtime-dependencies/v1",
        "profile": {
            "id": RUNTIME_PROFILE_ID,
            "python": "3.12",
            "platform": "linux_x86_64_manylinux_2_28",
            "source_lock_sha256": _hash_path(lock_path) if lock_path.is_file() else None,
        },
        "subject_digest": subject.get("digest"),
        "evidence_classes": ["INFERRED", "RESOLVED"],
        "inferred_requirements": inferred,
        # Canonical component array consumed by the bounded offline adapters.
        "components": components,
        "resolved_components": components,
        "coverage": {
            "python_files_discovered": all_python_count,
            "python_files_analyzed": len(python_paths) - len(parse_errors),
            "required_imports": sum(1 for item in inferred if item["required_for_fixed_loader"]),
            "optional_model_card_imports": sum(1 for item in inferred if not item["required_for_fixed_loader"]),
            "unresolved_required": sorted(set(unresolved_required)),
            "unresolved_optional": sorted(set(unresolved_optional)),
            "parse_errors": parse_errors[:100],
            "runtime_components": len(components),
        },
    }
    inventory_path = output / "runtime-components.json"
    inventory_path.write_text(json.dumps(inventory, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    artifacts = {
        path.name: {"sha256": _hash_path(path), "size_bytes": path.stat().st_size}
        for path in (requirements_path, osv_path, inventory_path)
    }
    truncated = all_python_count > len(python_paths)
    status = (
        "INCOMPLETE" if lock_errors or parse_errors or truncated or unresolved_required
        else "WARNING" if unresolved_optional
        else "PASS"
    )
    findings = [
        {
            "id": "runtime_dependency_unresolved",
            "severity": "high",
            "import_name": name,
            "evidence_class": "repository_code",
        }
        for name in sorted(set(unresolved_required))
    ] + [
        {
            "id": "optional_model_card_dependency_unresolved",
            "severity": "low",
            "import_name": name,
            "evidence_class": "model_card_example",
        }
        for name in sorted(set(unresolved_optional))
    ]
    result = _scanner_result(
        name="shakerscan-runtime-dependencies",
        version="1",
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings[:1000],
        coverage={**inventory["coverage"], "inventory_truncated": truncated},
        execution={
            "required": True,
            "profile_id": RUNTIME_PROFILE_ID,
            "generated_artifacts": artifacts,
            "lock_errors": lock_errors,
            "network_used": False,
            "repository_mutated": False,
        },
        summary={
            "profile": inventory["profile"],
            "inferred_requirements": inferred,
            "resolved_components": components,
            "requirements_sha256": artifacts["requirements.txt"]["sha256"],
            "osv_input_sha256": artifacts["osv-scanner.json"]["sha256"],
            "inventory_sha256": artifacts["runtime-components.json"]["sha256"],
            "coverage_class": (
                "resolved_fixed_runtime" if status == "PASS" else "resolved_with_optional_gap"
                if status == "WARNING" else "incomplete"
            ),
        },
    )
    return result, output


def runtime_dependency_failure_result(subject: dict[str, Any], exc: Exception) -> dict[str, Any]:
    """Convert materialization defects into explicit fail-closed evidence."""
    now = _utc_iso()
    return _scanner_result(
        name="shakerscan-runtime-dependencies",
        version="1",
        status="INCOMPLETE",
        subject=subject,
        started_at=now,
        finished_at=now,
        findings=[{
            "id": "runtime_dependency_evidence_failed",
            "severity": "high",
            "error_class": type(exc).__name__,
        }],
        coverage={"complete": False},
        execution={
            "required": True,
            "error": f"{type(exc).__name__}: {str(exc)[:500]}",
            "profile_id": RUNTIME_PROFILE_ID,
            "network_used": False,
            "repository_mutated": False,
        },
    )


def run_builtin_sbom_scan(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    root = subject_path if subject_path.is_dir() else subject_path.parent
    files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
    dependency_paths = [path for path in files if _is_dependency_file(path.name)]
    components: list[dict[str, Any]] = []
    unpinned: list[dict[str, str]] = []
    for path in dependency_paths:
        parsed, path_unpinned = _requirement_components(path)
        components.extend(parsed)
        unpinned.extend({"path": path.relative_to(root).as_posix(), "requirement": item} for item in path_unpinned)
    unique = {
        (item.get("purl") or f"{item.get('name')}@{item.get('version')}"): item for item in components
    }
    normalized_components = [unique[key] for key in sorted(unique)]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "provenance_class": "shakerscan_generated",
        "subject_digest": subject.get("digest"),
        "components": normalized_components,
    }
    sbom["serialNumber"] = f"urn:uuid:{_sha256_json(sbom)[:32]}"
    status = "INCOMPLETE" if inventory_truncated else "WARNING" if unpinned else "PASS"
    return _scanner_result(
        name="shakerscan-sbom",
        version="1",
        status=status,
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=[{"id": "unpinned_dependency", "severity": "medium", **item} for item in unpinned[:1000]],
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": len(files),
            "inventory_truncated": inventory_truncated,
            "dependency_files_discovered": len(dependency_paths),
            "components_generated": len(normalized_components),
        },
        execution={"required": True},
        summary={
            # The full CycloneDX document remains downloadable evidence.  The
            # compact summary is what reports should render by default.
            "sbom": sbom,
            "sbom_sha256": _sha256_json(sbom),
            "sbom_summary": {
                "format": "CycloneDX 1.5",
                "component_count": len(normalized_components),
                "dependency_files": len(dependency_paths),
                "unpinned_dependencies": len(unpinned),
                "inventory_complete": not inventory_truncated,
                "subject_digest": subject.get("digest"),
            },
        },
    )


BINARY_MAGIC = {
    b"\x7fELF": "elf",
    b"MZ": "portable_executable",
    b"\xcf\xfa\xed\xfe": "mach_o_64",
    b"\xfe\xed\xfa\xcf": "mach_o_64_be",
}


def run_builtin_binary_inventory(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    root = subject_path if subject_path.is_dir() else subject_path.parent
    files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
    binaries: list[dict[str, Any]] = []
    for path in files:
        with path.open("rb") as handle:
            prefix = handle.read(8)
        binary_format = next((kind for magic, kind in BINARY_MAGIC.items() if prefix.startswith(magic)), None)
        if binary_format:
            binaries.append({
                "id": "native_binary_present",
                "severity": "high",
                "path": path.relative_to(root).as_posix(),
                "format": binary_format,
                "sha256": _hash_path(path),
            })
    return _scanner_result(
        name="shakerscan-binary-inventory",
        version="1",
        status="INCOMPLETE" if inventory_truncated else "WARNING" if binaries else "PASS",
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=binaries[:1000],
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": len(files),
            "inventory_truncated": inventory_truncated,
            "native_binaries": len(binaries),
        },
        execution={"required": True},
    )


LICENSE_MARKERS = {
    "AGPL-3.0-only": ("gnu affero general public license", "version 3"),
    "LGPL-3.0-only": ("gnu lesser general public license", "version 3"),
    "LGPL-2.1-only": ("gnu lesser general public license", "version 2.1"),
    "GPL-3.0-only": ("gnu general public license", "version 3"),
    "GPL-2.0-only": ("gnu general public license", "version 2"),
    "MPL-2.0": ("mozilla public license", "version 2.0"),
    "EPL-2.0": ("eclipse public license", "version 2.0"),
    "Apache-2.0": ("apache license", "version 2.0"),
    "MIT": ("permission is hereby granted, free of charge",),
    "BSD-3-Clause": ("redistribution and use in source and binary forms", "neither the name"),
    "BSD-2-Clause": ("redistribution and use in source and binary forms",),
    "ISC": ("permission to use, copy, modify, and/or distribute",),
    "BSL-1.0": ("boost software license - version 1.0",),
    "Unlicense": ("free and unencumbered software released into the public domain",),
    "CC0-1.0": ("cc0 1.0 universal",),
}


def _identify_license_text(text: str) -> list[str]:
    matches = [
        spdx for spdx, markers in LICENSE_MARKERS.items()
        if all(marker in text for marker in markers)
    ]
    # The two-clause BSD signature is a strict subset of the three-clause
    # signature. Do not manufacture an ambiguous dual-license result.
    if "BSD-3-Clause" in matches and "BSD-2-Clause" in matches:
        matches.remove("BSD-2-Clause")
    # GNU family names contain "general public license". Prefer the explicit
    # Affero/Lesser signature over a generic GPL match from the same text.
    if any(item.startswith(("AGPL-", "LGPL-")) for item in matches):
        matches = [item for item in matches if not item.startswith("GPL-")]
    return matches


def run_builtin_license_inventory(subject_path: Path, subject: dict[str, Any]) -> dict[str, Any]:
    started_at = _utc_iso()
    if not subject_path.is_dir():
        return _scanner_result(
            name="shakerscan-license-inventory",
            version="1",
            status="NOT_APPLICABLE",
            subject=subject,
            started_at=started_at,
            finished_at=_utc_iso(),
            coverage={"license_files_discovered": 0, "license_files_analyzed": 0},
            execution={"required": True},
        )
    files, files_discovered, inventory_truncated = _subject_file_inventory(subject_path)
    candidates = [
        path for path in files
        if path.name.lower().startswith(("license", "licence", "copying", "notice"))
    ]
    inventory: list[dict[str, Any]] = []
    for path in candidates:
        raw_text = path.read_text("utf-8", errors="replace")[:1_000_000]
        matches = _identify_license_text(raw_text.lower())
        copyright_notices = list(dict.fromkeys(
            line.strip()[:500]
            for line in raw_text.splitlines()
            if ("copyright" in line.casefold() or "©" in line) and line.strip()
        ))[:50]
        inventory.append({
            "path": path.relative_to(subject_path).as_posix(),
            "sha256": _hash_path(path),
            "spdx_candidates": matches,
            "copyright_notices": copyright_notices,
            "requires_legal_review": len(matches) != 1,
        })
    findings = [
        {"id": "license_unidentified", "severity": "medium", "path": item["path"]}
        for item in inventory if item["requires_legal_review"]
    ]
    if not candidates:
        findings.append({"id": "license_file_missing", "severity": "medium"})
    return _scanner_result(
        name="shakerscan-license-inventory",
        version="1",
        status="INCOMPLETE" if inventory_truncated else "WARNING" if findings else "PASS",
        subject=subject,
        started_at=started_at,
        finished_at=_utc_iso(),
        findings=findings,
        coverage={
            "files_discovered": files_discovered,
            "files_enumerated": len(files),
            "inventory_truncated": inventory_truncated,
            "license_files_discovered": len(candidates),
            "license_files_analyzed": len(inventory),
        },
        execution={"required": True, "rules_sha256": _sha256_json(LICENSE_MARKERS)},
        summary={"licenses": inventory},
    )


def materialize_snapshot_tree(snapshot: dict[str, Any], quarantine_dir: Path, destination: Path) -> Path:
    """Create a path-preserving disposable view over content-addressed objects."""
    destination.mkdir(parents=True, exist_ok=False)
    seen_casefold: set[str] = set()
    for item in snapshot.get("files") or []:
        path = str(item.get("path") or "")
        parts = path.split("/")
        if not path or any(part in {"", ".", ".."} for part in parts) or "\\" in path:
            raise ValueError("snapshot contains an unsafe path")
        folded = path.casefold()
        if folded in seen_casefold:
            raise ValueError("snapshot contains a case-colliding path")
        seen_casefold.add(folded)
        digest = str(item.get("sha256") or "")
        if len(digest) != 64:
            raise ValueError("snapshot file is missing a SHA-256 digest")
        source = quarantine_dir / "sha256" / digest[:2] / digest
        if not source.is_file() or source.is_symlink():
            raise FileNotFoundError("snapshot quarantine object is missing")
        target = destination.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Do not hard-link: later read-only permission changes for an
        # unprivileged scanner must never mutate the quarantine inode.
        shutil.copyfile(source, target)
        os.chmod(target, 0o444)
    return destination


def reconcile_vulnerability_evidence(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicate package advisories while preserving scanner agreement."""
    severity_rank = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    for result in results:
        scanner_name = str(result.get("scanner", {}).get("name") or "unknown")
        if scanner_name not in {"trivy", "osv-scanner", "pip-audit"}:
            continue
        for finding in result.get("findings") or []:
            if not isinstance(finding, dict) or not finding.get("package"):
                continue
            identifiers = [str(finding.get("id") or ""), *[str(item) for item in finding.get("aliases") or []]]
            canonical = _canonical_vulnerability_id(identifiers)
            package = _normalized_distribution_name(str(finding.get("package") or "unknown"))
            version = str(finding.get("installed_version") or "unknown")
            key = (package, version, canonical)
            entry = groups.setdefault(key, {
                "id": canonical,
                "package": package,
                "installed_version": version,
                "severity": "unknown",
                "severity_source": None,
                "aliases": set(),
                "fixed_versions": set(),
                "sources": set(),
                "source_evidence_sha256": {},
            })
            severity = str(finding.get("severity") or "unknown").lower()
            if severity_rank.get(severity, 0) > severity_rank.get(str(entry["severity"]), 0):
                entry["severity"] = severity
                entry["severity_source"] = (
                    scanner_name if finding.get("severity_source") != "not_reported" else None
                )
            entry["aliases"].update(item for item in identifiers if item)
            entry["fixed_versions"].update(str(item) for item in finding.get("fixed_versions") or [] if str(item))
            entry["sources"].add(scanner_name)
            if finding.get("evidence_sha256"):
                entry["source_evidence_sha256"][scanner_name] = finding["evidence_sha256"]
    inventory: list[dict[str, Any]] = []
    for key in sorted(groups):
        item = groups[key]
        normalized = {
            **item,
            "aliases": sorted(item["aliases"]),
            "fixed_versions": sorted(item["fixed_versions"]),
            "sources": sorted(item["sources"]),
            "source_evidence_sha256": dict(sorted(item["source_evidence_sha256"].items())),
        }
        normalized["agreement"] = len(normalized["sources"])
        normalized["evidence_sha256"] = _sha256_json(normalized)
        inventory.append(normalized)
    return {
        "vulnerabilities": inventory,
        "summary": {
            "total": len(inventory),
            "critical": sum(1 for item in inventory if item["severity"] == "critical"),
            "high": sum(1 for item in inventory if item["severity"] == "high"),
            "medium": sum(1 for item in inventory if item["severity"] == "medium"),
            "low": sum(1 for item in inventory if item["severity"] == "low"),
            "packages_affected": len({item["package"] for item in inventory}),
            "multi_scanner_agreement": sum(1 for item in inventory if item["agreement"] > 1),
            "sources_completed": sorted({
                str(item.get("scanner", {}).get("name")) for item in results
                if item.get("scanner", {}).get("name") in {"trivy", "osv-scanner", "pip-audit"}
                and item.get("execution", {}).get("status") in {"PASS", "WARNING", "FAIL"}
            }),
        },
    }


def generated_evidence_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    statuses = {
        str(item.get("scanner", {}).get("name") or "unknown"): str(item.get("execution", {}).get("status") or "CRASHED")
        for item in results
    }
    expectations = []
    for item in results:
        scanner = item.get("scanner") if isinstance(item.get("scanner"), dict) else {}
        execution = item.get("execution") if isinstance(item.get("execution"), dict) else {}
        name = str(scanner.get("name") or "unknown")
        status = str(execution.get("status") or "CRASHED")
        required = bool(execution.get("required"))
        acceptable = ["PASS", "NOT_APPLICABLE"] if required else ["PASS", "WARNING", "NOT_APPLICABLE"]
        expectations.append({
            "scanner": name,
            "required": required,
            "applicability": execution.get("applicability") or "built_in",
            "reason": execution.get("reason"),
            "acceptable_statuses": acceptable,
            "actual_status": status,
            "satisfied": status in acceptable,
        })
    vulnerabilities = reconcile_vulnerability_evidence(results)
    trivy_result = next((
        item for item in results if item.get("scanner", {}).get("name") == "trivy"
    ), {})
    runtime_result = next((
        item for item in results
        if item.get("scanner", {}).get("name") == "shakerscan-runtime-dependencies"
    ), {})
    runtime_summary = runtime_result.get("summary") if isinstance(runtime_result.get("summary"), dict) else {}
    return {
        "schema_version": "model-intake-generated-evidence/v1",
        "provenance_class": "shakerscan_generated",
        "results": results,
        "statuses": statuses,
        "expectation_matrix": expectations,
        "required_non_pass": [
            name
            for name, status in statuses.items()
            if status in REQUIRED_NON_PASS_STATUSES
            and next(
                (bool(item.get("execution", {}).get("required")) for item in results if item.get("scanner", {}).get("name") == name),
                False,
            )
        ],
        "runtime_dependencies": {
            "status": runtime_result.get("execution", {}).get("status") if runtime_result else "NOT_RUN",
            "profile": runtime_summary.get("profile"),
            "coverage_class": runtime_summary.get("coverage_class"),
            "inferred_requirements": runtime_summary.get("inferred_requirements") or [],
            "resolved_components": runtime_summary.get("resolved_components") or [],
            "evidence_sha256": runtime_result.get("evidence_sha256") if runtime_result else None,
        },
        "vulnerability_summary": vulnerabilities["summary"],
        "vulnerability_inventory": vulnerabilities["vulnerabilities"],
        "trivy_db_updated_at": trivy_result.get("execution", {}).get("database_updated_at"),
        "evidence_sha256": _sha256_json(results),
    }


def scan_materialized_snapshot(
    snapshot_root: Path,
    *,
    artifact_relative_path: str,
    snapshot_sha256: str,
    profile: str = "strict",
) -> dict[str, Any]:
    """Rescan one already materialized, immutable repository snapshot.

    This is used for Firecracker conversion outputs. It intentionally accepts no
    URL, command, scanner override, or caller-authored manifest.
    """
    root = snapshot_root.resolve(strict=True)
    relative = Path(artifact_relative_path)
    if not root.is_dir() or relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise ValueError("materialized model snapshot or artifact path is invalid")
    artifact = (root / relative).resolve(strict=True)
    if root not in artifact.parents or not artifact.is_file() or artifact.is_symlink():
        raise ValueError("materialized model artifact escapes the snapshot")
    if not re.fullmatch(r"[0-9a-f]{64}", snapshot_sha256):
        raise ValueError("materialized model snapshot digest is invalid")
    subject = {
        "kind": "repository_snapshot",
        "filename": artifact.name,
        "digest": f"sha256:{snapshot_sha256}",
        "complete": True,
    }
    results = [
        # The selected deployment artifact can be safetensors while the same
        # immutable repository still ships a legacy .bin/.pt/.pkl alternate.
        # Serialization coverage must inspect the complete snapshot, not only
        # the preferred artifact.
        run_builtin_pickle_scan(root, subject),
        run_builtin_source_scan(root, subject),
        run_builtin_secret_scan(root, subject),
        run_builtin_malware_scan(root, subject),
        run_builtin_sbom_scan(root, subject),
        run_builtin_binary_inventory(root, subject),
        run_builtin_license_inventory(root, subject),
    ]
    with tempfile.TemporaryDirectory(prefix="model-intake-runtime-dependencies-") as dependency_tmp:
        try:
            runtime_result, dependency_root = materialize_runtime_dependency_evidence(
                root, Path(dependency_tmp) / "evidence", subject,
            )
        except Exception as exc:
            runtime_result = runtime_dependency_failure_result(subject, exc)
            dependency_root = None
        results.append(runtime_result)
        for planned in resolve_scanner_plan(root, profile=profile):
            spec = planned["spec"]
            if not planned["applicable"]:
                now = datetime.now(timezone.utc).isoformat()
                results.append(_scanner_result(
                    name=spec.name,
                    version=None,
                    status="NOT_APPLICABLE",
                    subject=subject,
                    started_at=now,
                    finished_at=now,
                    coverage={"files_considered": planned["files_considered"]},
                    execution={
                        "required": False,
                        "reason": planned["reason"],
                        "adapter_kind": spec.adapter_kind,
                        "applicability": spec.applicability,
                        "target_scope": spec.target_scope,
                    },
                ))
                continue
            # ModelScan accepts a directory and must inspect every serialized
            # alternate in the immutable snapshot. Limiting it to the selected
            # safetensors artifact produced an unexplained exit-code error and,
            # more importantly, skipped a co-published legacy pickle model.
            scanner_subject = root if spec.name == "modelscan" else (
                artifact if spec.target_scope == "artifact" else root
            )
            repository_result = run_external_scanner(spec, scanner_subject, subject)
            if spec.name == "trivy" and dependency_root is not None:
                runtime_trivy = run_external_scanner(spec, dependency_root, subject)
                repository_result = combine_trivy_repository_and_runtime(
                    repository_result, runtime_trivy, subject,
                )
            results.append(repository_result)
        if dependency_root is not None:
            for planned in resolve_scanner_plan(
                dependency_root, profile=profile, evidence_scope="dependency_evidence",
            ):
                results.append(run_external_scanner(planned["spec"], dependency_root, subject))
    summary = generated_evidence_summary(results)
    severity = {
        str(finding.get("severity") or "").lower()
        for scanner_result in results
        for finding in scanner_result.get("findings") or [] if isinstance(finding, dict)
    }
    required_non_pass = [
        item for item in results
        if item.get("execution", {}).get("status") in REQUIRED_NON_PASS_STATUSES
        and bool(item.get("execution", {}).get("required"))
    ]
    status = (
        "FAIL" if severity.intersection({"critical", "high"})
        else "PASS" if not required_non_pass
        else "REVIEW_REQUIRED" if all(
            item.get("execution", {}).get("status") == "WARNING" for item in required_non_pass
        )
        else "FAIL"
    )
    return {**summary, "status": status}
