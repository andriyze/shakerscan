#!/usr/bin/env python3
"""Run every database-backed Python test against real PostgreSQL and Redis, with no env skips.

The complete Python suite runs without databases, so every test that needs a disposable
PostgreSQL database or Redis skips there. This runner is the other half of that contract:

* it discovers the database-backed test files from source (``*_postgres.py`` files, and any
  test file that reads, directly or through a ``tests`` module it imports, a ``*TEST*_DSN``,
  ``*TEST*_DATABASE_URL``, ``*TEST*_REDIS_URL`` or ``*TEST*_POSTGRES_CONTAINER`` variable);
* it refuses to run when a discovered variable has no provisioning entry below;
* it creates a separate database for every PostgreSQL variable, sets every
  ``*_POSTGRES_REQUIRED`` flag, and runs the discovered files with the same import-layout
  partition and whole-group collection the complete suite uses;
* ``--verify`` fails when any test in a discovered file skipped, xfailed or xpassed (unless it is
  on the commented ALLOWED_NOT_PASSED list), failed, or when a discovered file passed no case;
* ``--cross-check`` fails when a test that the database-less complete suite skipped for a missing
  database, or skipped in a module run here, did not pass here, so a database-backed test outside the discovery rule cannot hide.

CI splits the run across machines with ``--shard K/N``: each shard runs a fixed, disjoint slice of
the discovered files (balanced by scripts/python_suite_durations.py), verifies its own report and
records the files it ran. ``--merge-shards N`` then refuses to write the one database-backed report
unless the N manifests cover every discovered file exactly once, and verifies the merged report,
which ``--cross-check`` then checks against the complete suite once.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import functools
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit, urlunsplit
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.python_suite_durations import balance_groups, load as load_durations  # noqa: E402
from scripts.run_complete_python_suite import (  # noqa: E402
    SHARD_SELECT_ENV,
    CompleteSuiteError,
    _run_group,
    merge_junit_reports,
    parse_shard,
    partition_test_files,
)

SERVICE_ENV = re.compile(
    r"^[A-Z][A-Z0-9_]*TEST[A-Z0-9_]*_(?:DSN|DATABASE_URL|REDIS_URL|POSTGRES_CONTAINER)$"
)
REQUIRED_FLAG = re.compile(r"^[A-Z][A-Z0-9_]*_POSTGRES_REQUIRED$")
# Skip reasons that mean "no database/Redis was provided". Other skips (a missing browser,
# native tool or release-only schema) are reported but belong to other gates.
ENV_SKIP = re.compile(
    r"postgres|database|\bdsn\b|_dsn\b|database_url|redis|restore fixture|asyncpg",
    re.IGNORECASE,
)

# Each variable gets its own database. Modules that read the same variable share that database,
# as they do in their dedicated workflows, and run one after another.
POSTGRES_DATABASES = {
    "API_P2_TEST_DATABASE_URL": "shakerscan_api_p2_test",
    "ASM_DISPATCH_TEST_DATABASE_URL": "shakerscan_asm_dispatch_test",
    "ASSURANCE_TEST_DATABASE_URL": "shakerscan_assurance_test",
    "COLLECTION_TEST_DATABASE_URL": "shakerscan_collection_retry_test",
    "CREDENTIAL_GRANTS_TEST_DATABASE_URL": "shakerscan_credential_grants_test",
    "DISCOVERED_SECRETS_TEST_DATABASE_URL": "shakerscan_discovered_secrets_test",
    "DISCOVERY_TEST_DATABASE_URL": "shakerscan_discovery_test",
    "EVIDENCE_INTEGRITY_TEST_DATABASE_URL": "shakerscan_evidence_integrity_test",
    "EXPOSURE_ASSETS_TEST_DATABASE_URL": "shakerscan_exposure_assets_test",
    "FINDINGS_LIST_TEST_DATABASE_URL": "shakerscan_findings_list_test",
    "FINDINGS_PROOF_SQL_TEST_DATABASE_URL": "shakerscan_proof_sql_test",
    "FINDING_SERVICE_TEST_POSTGRES_DSN": "shakerscan_finding_service_test",
    "FINDING_VERDICT_TEST_DATABASE_URL": "shakerscan_verdict_test",
    "HUNT_TEST_POSTGRES_DSN": "hunt_records",
    "LIFECYCLE_TEST_DATABASE_URL": "shakerscan_lifecycle_test",
    "LIST_CONTRACT_TEST_DATABASE_URL": "shakerscan_list_contract_test",
    "LOOPS_TEST_DATABASE_URL": "shakerscan_loops_test",
    "REQUEST_GUARDS_TEST_DATABASE_URL": "shakerscan_request_guards_test",
    "SERVICE_INTELLIGENCE_TEST_DATABASE_URL": "shakerscan_service_intelligence_test",
    "SHAKERSCAN_TEST_HUNT_LEDGER_DSN": "shakerscan_hunt_ledger_test",
    "SHAKERSCAN_TEST_PUBLIC_RETRY_DSN": "shakerscan_public_retry_test",
    "SHAKERSCAN_TEST_SCHEDULE_DATABASE_URL": "maintenance_test",
    "SUBDOMAIN_TARGETS_TEST_DATABASE_URL": "shakerscan_subdomain_test",
    "TARGET_ASSET_TEST_DATABASE_URL": "target_assets_test",
    "TARGET_CREATE_TEST_DATABASE_URL": "shakerscan_target_create_test",
    "TARGETS_AT_SCALE_TEST_DATABASE_URL": "shakerscan_targets_at_scale_test",
    "TARGETS_SCALE_TEST_DATABASE_URL": "shakerscan_targets_scale_test",
    "TENANT_TEST_DATABASE_URL": "shakerscan_tenant_test",
    "UI_ENDPOINTS_TEST_DATABASE_URL": "shakerscan_ui_endpoints_test",
}
REDIS_DATABASES = {
    "LOOPS_TEST_REDIS_URL": 13,
    "SHAKERSCAN_TEST_REDIS_URL": 14,
    "SSH_TEST_REDIS_URL": 15,
}
# The dump/restore acceptance inspects the labelled, auto-removed container behind the DSN.
CONTAINER_ENV = "ASSURANCE_TEST_POSTGRES_CONTAINER"
PROVISIONED = frozenset((*POSTGRES_DATABASES, *REDIS_DATABASES, CONTAINER_ENV))
REPORT = "postgres-python.xml"
MANIFEST = "postgres-manifest.json"
SHARD_MANIFEST_SCHEMA = "shakerscan-postgres-suite-shard/v1"
# Test ids (``classname::name``) in a discovered file that may legitimately skip or xfail here,
# each with a comment saying why. Anything else that does not pass fails the job.
ALLOWED_NOT_PASSED: dict[str, str] = {}


class PostgresSuiteError(RuntimeError):
    """The database-backed suite is incomplete or skipped for a missing database."""


def _string_literals(tree: ast.AST) -> set[str]:
    return {
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def _local_imports(tree: ast.AST, tests_root: Path) -> set[Path]:
    """Modules under ``tests/`` that a test file imports (``tests.x`` or ``from tests import x``)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    paths = set()
    for name in names:
        parts = name.split(".")
        if parts[0] != "tests" or len(parts) < 2:
            continue
        candidate = tests_root.joinpath(*parts[1:]).with_suffix(".py")
        if candidate.is_file():
            paths.add(candidate.resolve())
    return paths


def _service_names(
    path: Path, tests_root: Path, cache: dict[Path, frozenset[str]], visiting: set[Path],
) -> frozenset[str]:
    """Service variables a test module reads itself or through the ``tests`` modules it imports."""
    path = path.resolve()
    if path in cache:
        return cache[path]
    if path in visiting:
        return frozenset()
    visiting.add(path)
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = {value for value in _string_literals(tree) if SERVICE_ENV.match(value)}
    for dependency in _local_imports(tree, tests_root):
        names.update(_service_names(dependency, tests_root, cache, visiting))
    visiting.discard(path)
    cache[path] = frozenset(names)
    return cache[path]


def discover(repo_root: Path) -> dict[Path, frozenset[str]]:
    """Every database-backed test file, with the service variables it needs."""
    tests_root = (repo_root / "tests").resolve()
    cache: dict[Path, frozenset[str]] = {}
    found = {}
    for path in sorted(tests_root.rglob("test_*.py")):
        names = _service_names(path, tests_root, cache, set())
        if path.name.endswith("_postgres.py"):
            names |= {"*_postgres.py"}
        if names:
            found[path.resolve()] = names
    if not found:
        raise PostgresSuiteError("no database-backed test files were discovered")
    return found


def required_flags(repo_root: Path) -> tuple[str, ...]:
    flags = set()
    for path in (repo_root / "tests").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        flags.update(value for value in _string_literals(tree) if REQUIRED_FLAG.match(value))
    return tuple(sorted(flags))


def unprovisioned(found: dict[Path, frozenset[str]]) -> dict[str, list[str]]:
    missing: dict[str, list[str]] = {}
    for path, names in found.items():
        for name in sorted(names - PROVISIONED - {"*_postgres.py"}):
            missing.setdefault(name, []).append(path.name)
    return missing


def _with_database(server_url: str, database: str) -> str:
    parts = urlsplit(server_url)
    return urlunsplit(parts._replace(path="/" + database, query="", fragment=""))


def service_environment(
    repo_root: Path, *, postgres_url: str, redis_url: str, container: str,
    withhold: tuple[str, ...] = (),
) -> dict[str, str]:
    env = {name: _with_database(postgres_url, db) for name, db in POSTGRES_DATABASES.items()}
    env.update({name: _with_database(redis_url, str(db)) for name, db in REDIS_DATABASES.items()})
    env[CONTAINER_ENV] = container
    env.update({flag: "1" for flag in required_flags(repo_root)})
    for name in withhold:
        env.pop(name, None)
    return env


async def _create_databases(postgres_url: str) -> None:
    import asyncpg

    conn = await asyncpg.connect(_with_database(postgres_url, "postgres"))
    try:
        existing = {row["datname"] for row in await conn.fetch("SELECT datname FROM pg_database")}
        for database in sorted(set(POSTGRES_DATABASES.values()) - existing):
            # Names come from the fixed table above, never from input.
            await conn.execute(f'CREATE DATABASE "{database}"')
    finally:
        await conn.close()


def _module_prefix(repo_root: Path, path: Path) -> str:
    return ".".join(path.relative_to(repo_root).with_suffix("").parts)


def _cases(report: Path) -> list[ET.Element]:
    if not report.is_file():
        raise PostgresSuiteError(f"missing JUnit report {report}")
    return list(ET.parse(report).getroot().iter("testcase"))


def _case_id(case: ET.Element) -> str:
    return f"{case.get('classname', '')}::{case.get('name', '')}"


def _outcome(case: ET.Element) -> str:
    for tag in ("failure", "error", "skipped"):
        if case.find(tag) is not None:
            return tag
    return "passed"


def verify(repo_root: Path, report: Path, found: dict[Path, frozenset[str]]) -> list[str]:
    """Every discovered file must pass at least one case and skip or xfail none.

    The runner sets ``xfail_strict``, so an xpass is a failure and an xfail is a skip here.
    """
    cases = _cases(report)
    problems = []
    for case in cases:
        if _outcome(case) == "skipped" and _case_id(case) not in ALLOWED_NOT_PASSED:
            skip = case.find("skipped")
            reason = (skip.get("message") or skip.text or "").strip()
            kind = ("skipped for a missing database" if ENV_SKIP.search(reason)
                    else "skipped or xfailed with a database")
            problems.append(f"{kind}: {_case_id(case)} ({reason})")
    for path in found:
        prefix = _module_prefix(repo_root, path)
        own = [case for case in cases if case.get("classname", "") == prefix
               or case.get("classname", "").startswith(prefix + ".")]
        if not any(_outcome(case) == "passed" for case in own):
            problems.append(f"discovered file passed no test case: {path.relative_to(repo_root)}")
    if any(_outcome(case) in {"failure", "error"} for case in cases):
        problems.append("database-backed tests failed")
    if not cases:
        problems.append("the database-backed suite ran no test")
    return problems


def cross_check(full_report: Path, report: Path) -> list[str]:
    """Every case the complete suite skipped for a missing database, or skipped in a module this
    suite ran, must have passed here."""
    cases = _cases(report)
    passed = {_case_id(case) for case in cases if _outcome(case) == "passed"}
    modules = {case.get("classname", "") for case in cases}
    problems = []
    for case in _cases(full_report):
        skip = case.find("skipped")
        if skip is None or _case_id(case) in passed:
            continue
        reason = (skip.get("message") or skip.text or "").strip()
        if ENV_SKIP.search(reason) or case.get("classname", "") in modules:
            problems.append(f"skipped in the complete suite and not passed with databases: "
                            f"{_case_id(case)} ({reason})")
    return problems


@functools.lru_cache(maxsize=4)
def _import_layouts(repo_root: Path) -> tuple[frozenset[Path], ...]:
    """The resolved files of each import-layout group; parsed once per process."""
    return tuple(frozenset(path.resolve() for path in group)
                 for group in partition_test_files(repo_root))


def shard_files(
    repo_root: Path, found: dict[Path, frozenset[str]], index: int, count: int,
    durations: dict[str, float] | None = None,
) -> dict[Path, frozenset[str]]:
    """Shard K of N's slice of the discovered files, balanced by recorded durations.

    Every shard runs files of one import-layout group only, so it collects one group, not both.
    """
    if durations is None:
        durations = load_durations("postgres")
    names = {path: path.relative_to(repo_root).as_posix() for path in found}
    layouts = [[names[path] for path in found if path in group]
               for group in _import_layouts(repo_root.resolve())]
    chosen = set(balance_groups(layouts, count, durations)[index - 1])
    return {path: services for path, services in found.items() if names[path] in chosen}


def _shard_stem(index: int, count: int) -> str:
    return f"postgres-shard-{index}-of-{count}"


def _manifest(repo_root: Path, found: dict[Path, frozenset[str]], withheld: list[str]) -> str:
    return json.dumps({
        "files": {str(path.relative_to(repo_root)): sorted(names) for path, names in found.items()},
        "withheld": sorted(withheld),
    }, indent=2) + "\n"


def merge_shards(
    repo_root: Path, artifacts: Path, count: int, found: dict[Path, frozenset[str]],
) -> list[str]:
    """Prove the N shard manifests ran every discovered file exactly once, then write the one
    database-backed report and manifest from the shard reports. Returns the problems found."""
    expected = {str(path.relative_to(repo_root)) for path in found}
    seen: dict[str, int] = {}
    withheld: set[str] = set()
    reports: list[Path] = []
    problems: list[str] = []
    for index in range(1, count + 1):
        stem = _shard_stem(index, count)
        manifest_path = artifacts / f"{stem}-manifest.json"
        report = artifacts / f"{stem}-python.xml"
        if not manifest_path.is_file():
            problems.append(f"postgres shard {index}/{count} produced no manifest")
            continue
        if not report.is_file():
            problems.append(f"postgres shard {index}/{count} produced no JUnit report")
            continue
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if (manifest.get("schema") != SHARD_MANIFEST_SCHEMA or manifest.get("shard") != index
                or manifest.get("count") != count):
            problems.append(f"{manifest_path.name} does not describe postgres shard {index}/{count}")
            continue
        for name in manifest.get("files", {}):
            if name in seen:
                problems.append(f"{name} ran in postgres shards {seen[name]} and {index}")
            seen[name] = index
        withheld.update(manifest.get("withheld", []))
        reports.append(report)
    missing = sorted(expected - set(seen))
    unexpected = sorted(set(seen) - expected)
    if missing:
        problems.append(f"{len(missing)} database-backed test files ran in no postgres shard: "
                        f"{', '.join(missing[:10])}")
    if unexpected:
        problems.append(f"postgres shards ran files that are not database-backed: "
                        f"{', '.join(unexpected[:10])}")
    if problems:
        return problems
    merge_junit_reports(tuple(reports), artifacts / REPORT)
    (artifacts / MANIFEST).write_text(_manifest(repo_root, found, sorted(withheld)), encoding="utf-8")
    return []


def _summary(cases: list[ET.Element]) -> str:
    skipped = sum(case.find("skipped") is not None for case in cases)
    return f"{len(cases)} cases, {len(cases) - skipped} executed, {skipped} skipped"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--artifacts-dir", type=Path, default=Path("artifacts"))
    parser.add_argument("--postgres-url", help="server URL, e.g. postgresql://postgres@127.0.0.1:5432")
    parser.add_argument("--redis-url", help="server URL, e.g. redis://127.0.0.1:6379")
    parser.add_argument("--postgres-container", default="",
                        help="name of the labelled disposable container behind --postgres-url")
    parser.add_argument("--withhold", action="append", default=[], metavar="VARIABLE",
                        help="leave one service variable unset (proves --verify fails)")
    parser.add_argument("--list", action="store_true", help="print the discovered files and exit")
    parser.add_argument("--verify", type=Path, metavar="REPORT",
                        help="only check an existing database-backed report")
    parser.add_argument("--cross-check", nargs=2, type=Path, metavar=("FULL_REPORT", "REPORT"),
                        help="require every env-skipped test of FULL_REPORT to pass in REPORT")
    parser.add_argument("--shard", metavar="K/N",
                        help="run only shard K of N of the discovered files and write its manifest")
    parser.add_argument("--select-files", type=Path, metavar="JSON",
                        help="run only the listed database-backed test files (direct collection)")
    parser.add_argument("--merge-shards", type=int, metavar="N",
                        help="prove N shard manifests ran every discovered file exactly once, "
                             "then write and verify the one database-backed report")
    args = parser.parse_args(argv)
    if args.select_files and (args.shard or args.verify or args.merge_shards is not None or args.cross_check):
        parser.error("--select-files cannot be combined with --shard, --verify, "
                     "--merge-shards or --cross-check")
    if args.shard and (args.verify or args.merge_shards is not None or args.cross_check):
        parser.error("--shard runs one shard; it cannot be combined with --verify, "
                     "--merge-shards or --cross-check")
    if args.merge_shards is not None and (args.verify or args.cross_check):
        parser.error("--merge-shards cannot be combined with --verify or --cross-check")
    if args.merge_shards is not None and args.merge_shards < 1:
        parser.error("--merge-shards needs at least one shard")
    repo_root = Path(__file__).resolve().parents[1]

    if args.cross_check:
        problems = cross_check(*args.cross_check)
        for problem in problems:
            print(f"::error::{problem}")
        if not problems:
            print("every test the complete suite skipped for a missing database passed with one")
        return 1 if problems else 0

    found = discover(repo_root)
    missing = unprovisioned(found)
    if args.list:
        for path, names in found.items():
            print(f"{path.relative_to(repo_root)}\t{' '.join(sorted(names))}")
        print(f"{len(found)} database-backed test files")
    if missing:
        for name, files in sorted(missing.items()):
            print(f"::error::{name} has no provisioning entry in scripts/run_postgres_suite.py "
                  f"(read by {', '.join(files)})")
        return 1
    if args.list:
        return 0

    artifacts = (repo_root / args.artifacts_dir).resolve()
    report = artifacts / REPORT
    if args.merge_shards is not None:
        problems = merge_shards(repo_root, artifacts, args.merge_shards, found)
        if not problems:
            problems = verify(repo_root, report, found)
            print(f"database-backed suite: {len(found)} files in {args.merge_shards} shards, "
                  f"{_summary(_cases(report))}")
        for problem in problems:
            print(f"::error::{problem}")
        return 1 if problems else 0
    stem = None
    direct = False
    if args.select_files:
        wanted = set(json.loads(args.select_files.read_text(encoding="utf-8")))
        discovered_rel = {path.relative_to(repo_root).as_posix(): path for path in found}
        unknown = wanted - set(discovered_rel)
        if unknown:
            parser.error(f"--select-files names files outside the database-backed suite: {sorted(unknown)}")
        found = {discovered_rel[name]: found[discovered_rel[name]] for name in sorted(wanted)}
        if not found:
            print("database-backed suite: 0 selected files", flush=True)
            return 0
        stem = "postgres-scoped"
        report = artifacts / f"{stem}-python.xml"
        direct = True
    elif args.shard:
        try:
            shard = parse_shard(args.shard)
        except CompleteSuiteError as exc:
            parser.error(str(exc))
        found = shard_files(repo_root, found, *shard)
        if not found:
            parser.error(f"postgres shard {args.shard} has no test files; use fewer shards")
        stem = _shard_stem(*shard)
        report = artifacts / f"{stem}-python.xml"
    if args.verify is None:
        if not args.postgres_url or not args.redis_url:
            parser.error("--postgres-url and --redis-url are required to run the suite")
        asyncio.run(_create_databases(args.postgres_url))
        os.environ.update(service_environment(
            repo_root, postgres_url=args.postgres_url, redis_url=args.redis_url,
            container=args.postgres_container, withhold=tuple(args.withhold),
        ))
        # An unexpected pass of an xfail test fails; an xfail is reported as a skip and verified.
        os.environ["PYTEST_ADDOPTS"] = (os.environ.get("PYTEST_ADDOPTS", "") + " -o xfail_strict=true").strip()
        artifacts.mkdir(parents=True, exist_ok=True)
        package, compatibility = partition_test_files(repo_root)
        reports, failed_groups = [], []
        for name, paths, native in (("package", package, True),
                                    ("compatibility", compatibility, False)):
            select = tuple(path for path in paths if path.resolve() in found)
            group_report = artifacts / f"{stem or 'postgres'}-{name}-python.xml"
            group_report.unlink(missing_ok=True)
            code = _run_group(
                repo_root, name=f"postgres {name}", paths=paths, package_native=native,
                collect_only=False, coverage=False, coverage_file=artifacts / ".coverage.pg",
                junit_path=group_report, select=select,
                select_file=artifacts / f"{stem or 'postgres'}-{name}-files.json",
                direct=direct,
            )
            if select:
                reports.append(group_report)
            if code:
                failed_groups.append(f"{name} (pytest exit {code})")
        os.environ.pop(SHARD_SELECT_ENV, None)
        merge_junit_reports(tuple(reports), report)
        if stem is None:
            (artifacts / MANIFEST).write_text(
                _manifest(repo_root, found, args.withhold), encoding="utf-8")
        elif args.shard:
            (artifacts / f"{stem}-manifest.json").write_text(json.dumps({
                "schema": SHARD_MANIFEST_SCHEMA, "shard": shard[0], "count": shard[1],
                **json.loads(_manifest(repo_root, found, args.withhold)),
            }, indent=2) + "\n", encoding="utf-8")
    else:
        report = args.verify.resolve()

    cases = _cases(report)
    problems = verify(repo_root, report, found)
    if args.verify is None:
        problems += [f"pytest failed in the {group} group" for group in failed_groups]
    print(f"database-backed suite: {len(found)} files, {_summary(cases)}")
    for problem in problems:
        print(f"::error::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
