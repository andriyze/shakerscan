#!/usr/bin/env python3
"""Catch obsolete execution contracts in shipped methodology and core guidance.

This check does not judge vulnerability coverage from prose. It catches concrete integration
errors: dead local links, a second action-schema/approval system, and declaration/body drift.
Capability validity remains owned by the Hunt library loader.
"""
from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _load_request_verify_checks(root: Path) -> frozenset[str]:
    contract_path = root / "api" / "runtime" / "request_verify_contract.py"
    if not contract_path.is_file():
        contract_path = ROOT / "api" / "runtime" / "request_verify_contract.py"
    spec = importlib.util.spec_from_file_location("_request_verify_contract", contract_path)
    if spec is None or spec.loader is None:
        return frozenset()
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return frozenset(getattr(module, "CHECKS", ()))


REQUEST_VERIFY_CHECKS = _load_request_verify_checks(ROOT)

RETIRED = (
    "../schemas/", "../core/", "**Allowed adapters**", "**Default budget**",
    "The strictest applicable value wins", "the strictest applicable value still wins",
    "The action adapter is allowlisted by the selected skill",
    "Every adapter invocation must include a valid policy decision reference",
    "this skill cannot be bound to a hunt yet",
    "Bind this methodology only when its required",
)
_RV_CHECK_RE = re.compile(r"\bcheck\s*=\s*[`\"']?([a-z][a-z0-9_]*)[`\"']?")


def check(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    library = root / "skills" / "web"
    paths = sorted(library.glob("*.md")) + sorted((library / "core").glob("*.md"))
    if not paths:
        return ["Hunt methodology library is absent"]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        label = path.relative_to(root).as_posix()
        for retired in RETIRED:
            if retired in text:
                failures.append(f"{label}: retired execution instruction: {retired}")
        for href in re.findall(r"\[[^\]\n]+\]\(([^)\s]+)\)", text):
            parts = urlsplit(href)
            if parts.scheme or parts.netloc or not parts.path:
                continue
            target = path.parent / unquote(parts.path)
            if not target.exists():
                failures.append(f"{label}: missing local reference: {href}")
        if "## ShakerScan execution contract" not in text:
            continue
        try:
            meta = yaml.safe_load(text.split("---", 2)[1])
            if not isinstance(meta, dict):
                raise ValueError("metadata is not an object")
        except (IndexError, ValueError, yaml.YAMLError) as exc:
            failures.append(f"{label}: malformed declaration ({type(exc).__name__})")
            continue
        section = text.split("## ShakerScan execution contract", 1)[1].split("\n## ", 1)[0]
        declared = set(meta.get("capabilities") or ()) | set(meta.get("optional_capabilities") or ())
        documented = set(re.findall(r"`([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)`", section))
        # Missing implementation identifiers may be listed, but never treated as executors.
        expected = declared | set(meta.get("missing_capabilities") or ())
        if documented != expected:
            failures.append(f"{label}: execution names differ from declaration: "
                            f"missing={sorted(expected - documented)}, extra={sorted(documented - expected)}")
        for check_name in sorted(set(_RV_CHECK_RE.findall(section))):
            if check_name not in REQUEST_VERIFY_CHECKS:
                failures.append(f"{label}: unknown request.verify check in execution contract: {check_name}")
            elif "request.verify" not in declared:
                failures.append(f"{label}: references request.verify check={check_name} without declaring request.verify")
    installer = root / "install" / "index.sh"
    if installer.is_file():
        installer_text = installer.read_text(encoding="utf-8")
        for path in sorted(library.glob("[0-9]*.md")):
            if path.name not in installer_text:
                failures.append(f"install/index.sh: missing shipped methodology {path.name}")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    failures = check(args.root)
    if failures:
        print("\n".join(failures))
        return 1
    print("Hunt methodology integration: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
