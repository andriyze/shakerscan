from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from scripts.pytest_shard_select import SELECT_ENV
from scripts.run_complete_python_suite import (
    SHARD_MANIFEST_SCHEMA,
    SHARD_SELECT_ENV,
    CompleteSuiteError,
    _environment,
    _package_import_styles,
    merge_junit_reports,
    merge_shards,
    parse_shard,
    partition_test_files,
    shard_paths,
)
from scripts.python_suite_durations import balance, balance_groups, load as load_durations


def test_partition_is_exhaustive_disjoint_and_keeps_import_worlds_separate():
    root = Path(__file__).resolve().parents[1]
    package, compatibility = partition_test_files(root)
    discovered = set((root / "tests").rglob("test_*.py"))

    assert set(package).isdisjoint(compatibility)
    assert set(package) | set(compatibility) == discovered
    assert all("package" in _package_import_styles(path, root) for path in package)
    assert all(
        "package" not in _package_import_styles(path, root)
        for path in compatibility
    )


def test_partition_rejects_a_test_that_imports_both_api_layouts(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_mixed.py").write_text(
        "import api\nfrom api.scan import finalizer\n", encoding="utf-8",
    )
    (tests / "test_compat.py").write_text("value = 1\n", encoding="utf-8")

    with pytest.raises(CompleteSuiteError, match="mixes package and compatibility"):
        partition_test_files(tmp_path)


@pytest.mark.parametrize("package_native", [True, False])
def test_partition_environment_preserves_the_launch_interpreters_packages(package_native):
    root = Path(__file__).resolve().parents[1]
    env = _environment(root, package_native=package_native)
    paths = env["PYTHONPATH"].split(":")

    assert str(root) in paths
    assert str(root / "api") in paths
    assert str(root / "scanner") in paths
    assert any(
        path.endswith(("site-packages", "dist-packages")) for path in paths
    )


def test_junit_reports_are_combined_without_losing_suite_totals(tmp_path):
    first = tmp_path / "first.xml"
    second = tmp_path / "second.xml"
    output = tmp_path / "full.xml"
    first.write_text(
        '<testsuites><testsuite name="package" tests="2" failures="1" '
        'errors="0" skipped="0" time="0.5" /></testsuites>',
        encoding="utf-8",
    )
    second.write_text(
        '<testsuite name="compatibility" tests="3" failures="0" '
        'errors="1" skipped="1" time="1.25" />',
        encoding="utf-8",
    )

    merge_junit_reports((first, second), output)

    root = ET.parse(output).getroot()
    assert root.attrib == {
        "name": "v2-full-python",
        "tests": "5",
        "failures": "1",
        "errors": "1",
        "skipped": "1",
        "time": "1.750000",
    }
    assert [suite.get("name") for suite in root.findall("testsuite")] == [
        "package", "compatibility",
    ]


def _shard_fixture(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    for name in ("a", "b", "c"):
        (tests / f"test_pkg_{name}.py").write_text(
            "from api.scan import finalizer\n", encoding="utf-8",
        )
    for name in ("a", "b", "c", "d", "e"):
        (tests / f"test_compat_{name}.py").write_text("import api\n", encoding="utf-8")
    return partition_test_files(tmp_path)


def _write_shards(tmp_path, artifacts, count, *, drop=None, duplicate=None):
    package, compatibility = partition_test_files(tmp_path)
    artifacts.mkdir(exist_ok=True)
    for index in range(1, count + 1):
        package_slice, compatibility_slice = shard_paths(
            tmp_path, (package, compatibility), index, count, {})
        groups = {
            "package": [p.relative_to(tmp_path).as_posix() for p in package_slice],
            "compatibility": [p.relative_to(tmp_path).as_posix() for p in compatibility_slice],
        }
        for names in groups.values():
            if drop in names:
                names.remove(drop)
        if duplicate and index == count:
            groups["compatibility"].append(duplicate)
        stem = f"v2-shard-{index}-of-{count}"
        (artifacts / f"{stem}-manifest.json").write_text(json.dumps({
            "schema": SHARD_MANIFEST_SCHEMA, "shard": index, "count": count, **groups,
        }), encoding="utf-8")
        (artifacts / f"{stem}-python.xml").write_text(
            f'<testsuite name="shard{index}" tests="2" failures="0" errors="0" '
            f'skipped="0" time="1.0" />', encoding="utf-8",
        )


@pytest.mark.parametrize("count", [3, 4])
def test_shards_split_each_group_into_disjoint_exhaustive_slices(count):
    root = Path(__file__).resolve().parents[1]
    package, compatibility = partition_test_files(root)
    slices = [shard_paths(root, (package, compatibility), index, count)
              for index in range(1, count + 1)]
    for position, group in enumerate((package, compatibility)):
        parts = [set(part[position]) for part in slices]
        assert set().union(*parts) == set(group)
        assert sum(len(part) for part in parts) == len(group)
    assert all(part[0] or part[1] for part in slices)


def test_shards_are_balanced_by_the_recorded_durations():
    """Each of the six CI shards runs one import-layout group (so it collects one group, not
    both) and gets about a sixth of the recorded suite time; a file with no recorded time (a new
    test) still lands in exactly one shard."""
    root = Path(__file__).resolve().parents[1]
    durations = load_durations("python")
    assert durations, "scripts/python_suite_durations.json has no python table"
    package, compatibility = partition_test_files(root)
    totals = []
    for index in range(1, 7):
        chosen = shard_paths(root, (package, compatibility), index, 6, durations)
        assert bool(chosen[0]) != bool(chosen[1]), index  # exactly one group per shard
        totals.append(sum(durations.get(p.relative_to(root).as_posix(), 0.0)
                          for group in chosen for p in group))
    assert max(totals) - min(totals) <= max(durations.values()), totals
    grouped = balance_groups([["tests/test_a.py", "tests/test_b.py"], ["tests/test_c.py"]], 3,
                             {"tests/test_a.py": 4.0, "tests/test_b.py": 4.0, "tests/test_c.py": 1.0})
    assert grouped == [["tests/test_a.py"], ["tests/test_b.py"], ["tests/test_c.py"]]
    # Fewer shards than groups: groups mix rather than any file being dropped.
    assert sorted(sum(balance_groups([["a"], ["b"], ["c"]], 2, {}), [])) == ["a", "b", "c"]
    files = ["tests/test_a.py", "tests/test_b.py", "tests/test_c.py", "tests/test_new.py"]
    shards = balance(files, 2, {"tests/test_a.py": 10.0, "tests/test_b.py": 6.0,
                                "tests/test_c.py": 5.0})
    assert sorted(name for shard in shards for name in shard) == sorted(files)
    # Longest first: a (10), the new file at the mean (7), b (6), c (5).
    assert shards == [["tests/test_a.py", "tests/test_c.py"], ["tests/test_b.py", "tests/test_new.py"]]
    assert balance(files, 2, {}) == balance(list(reversed(files)), 2, {})


@pytest.mark.parametrize("value", ["0/4", "5/4", "1", "a/b", "2/0"])
def test_shard_selector_rejects_impossible_slices(value):
    with pytest.raises(CompleteSuiteError):
        parse_shard(value)


def test_merged_shards_must_cover_the_partition_exactly_once(tmp_path):
    _shard_fixture(tmp_path)
    artifacts = tmp_path / "artifacts"
    _write_shards(tmp_path, artifacts, 3)
    assert merge_shards(tmp_path, artifacts, 3) == 0
    root = ET.parse(artifacts / "v2-full-python.xml").getroot()
    assert root.get("tests") == "6"
    assert len(root.findall("testsuite")) == 3


def test_a_test_file_missing_from_every_shard_fails_the_merge(tmp_path):
    _shard_fixture(tmp_path)
    artifacts = tmp_path / "artifacts"
    _write_shards(tmp_path, artifacts, 2, drop="tests/test_compat_c.py")
    with pytest.raises(CompleteSuiteError, match="ran in no shard"):
        merge_shards(tmp_path, artifacts, 2)


def test_a_test_file_run_by_two_shards_fails_the_merge(tmp_path):
    _shard_fixture(tmp_path)
    artifacts = tmp_path / "artifacts"
    _write_shards(tmp_path, artifacts, 2, duplicate="tests/test_compat_a.py")
    with pytest.raises(CompleteSuiteError, match="ran in shards"):
        merge_shards(tmp_path, artifacts, 2)


def test_a_missing_shard_fails_the_merge(tmp_path):
    _shard_fixture(tmp_path)
    artifacts = tmp_path / "artifacts"
    _write_shards(tmp_path, artifacts, 3)
    (artifacts / "v2-shard-2-of-3-python.xml").unlink()
    with pytest.raises(CompleteSuiteError, match="shard 2/3 produced no JUnit report"):
        merge_shards(tmp_path, artifacts, 3)
    _write_shards(tmp_path, artifacts, 3)
    (artifacts / "v2-shard-3-of-3-manifest.json").unlink()
    with pytest.raises(CompleteSuiteError, match="shard 3/3 produced no manifest"):
        merge_shards(tmp_path, artifacts, 3)


def test_a_failed_shard_report_fails_the_merged_suite(tmp_path):
    _shard_fixture(tmp_path)
    artifacts = tmp_path / "artifacts"
    _write_shards(tmp_path, artifacts, 2)
    (artifacts / "v2-shard-1-of-2-python.xml").write_text(
        '<testsuite name="shard1" tests="2" failures="1" errors="0" skipped="0" time="1" />',
        encoding="utf-8",
    )
    assert merge_shards(tmp_path, artifacts, 2) == 1


def test_a_shard_collects_its_whole_group_but_runs_only_its_files(tmp_path):
    """Collection order, and so module-level import side effects, match the unsharded run."""
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_a.py").write_text(
        "import sys, types\n"
        "sys.modules.setdefault('shard_probe', types.SimpleNamespace(source='a'))\n"
        "def test_a():\n    pass\n",
        encoding="utf-8",
    )
    (tests / "test_b.py").write_text(
        "import shard_probe\n"
        "def test_b():\n    assert shard_probe.source == 'a'\n",
        encoding="utf-8",
    )
    selection = tmp_path / "select.json"
    selection.write_text(json.dumps(["tests/test_b.py"]), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(root), SHARD_SELECT_ENV: str(selection)}
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "-p", "scripts.pytest_shard_select", "--rootdir", str(tmp_path),
         "tests/test_a.py", "tests/test_b.py"],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 passed, 1 deselected" in result.stdout


def test_the_runner_and_the_plugin_agree_on_the_selection_variable():
    assert SHARD_SELECT_ENV == SELECT_ENV


def test_parallel_workers_reach_pytest_and_refuse_coverage(tmp_path):
    """--workers passes pytest-xdist's worker count and work stealing to both groups."""
    from unittest import mock
    import scripts.run_complete_python_suite as runner

    seen = []
    with mock.patch.object(runner.subprocess, "run") as run:
        run.return_value.returncode = 0
        with mock.patch.object(runner, "merge_junit_reports"):
            assert runner.main(["--artifacts-dir", str(tmp_path), "--workers", "auto"]) == 0
        seen = [call.args[0] for call in run.call_args_list]
    assert len(seen) == 2
    for command in seen:
        assert command[command.index("-n") + 1] == "auto"
        assert command[command.index("--dist") + 1] == "worksteal"
    for bad in (["--workers", "2", "--coverage"], ["--workers", "many"]):
        with pytest.raises(SystemExit):
            runner.main(["--artifacts-dir", str(tmp_path), *bad])
