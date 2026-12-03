#!/usr/bin/env python3
"""Balance the Python suite shards by measured test-file durations.

``scripts/python_suite_durations.json`` records how long every test file took in CI (the sum of
its JUnit case times): the ``python`` table from the complete suite's report, the ``postgres``
table from the database-backed suite's report. ``balance`` assigns files to N shards with the
longest-first greedy rule, so the shards finish at about the same time. A file with no recorded
duration (a new test) counts as the mean recorded duration of its table.

The assignment depends only on the file list, the committed table and N, so every shard computes
the same partition and the merge steps can prove that the shards ran every file exactly once.
Stale durations only make the shards less even; they never drop or repeat a file.

Refresh the table from a CI run's reports (the python-suite artifacts):

    python scripts/python_suite_durations.py \\
        --python v2-full-python.xml --postgres postgres-python.xml
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
DURATIONS_FILE = ROOT / "scripts" / "python_suite_durations.json"
TABLES = ("python", "postgres")


def load(table: str, path: Path = DURATIONS_FILE) -> dict[str, float]:
    """The recorded per-file durations of one table; empty when the file is absent."""
    if table not in TABLES:
        raise ValueError(f"unknown durations table {table!r}")
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(name): float(seconds) for name, seconds in data.get(table, {}).items()}


def balance(files: list[str], count: int, durations: dict[str, float]) -> list[list[str]]:
    """Split ``files`` into ``count`` disjoint shards of about equal recorded duration.

    Longest file first, each to the shard with the least total so far (lowest index on a tie).
    Every file lands in exactly one shard; each shard's list is sorted.
    """
    if count < 1:
        raise ValueError("count must be at least 1")
    names = sorted(set(files))
    known = [durations[name] for name in names if name in durations]
    default = sum(known) / len(known) if known else 1.0
    weight = {name: durations.get(name, default) for name in names}
    shards: list[list[str]] = [[] for _ in range(count)]
    totals = [0.0] * count
    for name in sorted(names, key=lambda item: (-weight[item], item)):
        index = min(range(count), key=lambda position: (totals[position], position))
        shards[index].append(name)
        totals[index] += weight[name]
    return [sorted(shard) for shard in shards]


def file_durations(report: Path, repo_root: Path = ROOT) -> dict[str, float]:
    """Sum the case times of a JUnit report per test file (``classname`` names the module)."""
    totals: dict[str, float] = {}
    resolved: dict[str, str | None] = {}
    for case in ET.parse(report).getroot().iter("testcase"):
        classname = case.get("classname", "")
        if classname not in resolved:
            parts = classname.split(".")
            resolved[classname] = None
            # The longest dotted prefix that is a test file: a class name may follow the module.
            for end in range(len(parts), 0, -1):
                candidate = Path(*parts[:end]).with_suffix(".py")
                if (repo_root / candidate).is_file():
                    resolved[classname] = candidate.as_posix()
                    break
        name = resolved[classname]
        if name is not None:
            totals[name] = totals.get(name, 0.0) + float(case.get("time", "0") or 0)
    return totals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--python", type=Path, required=True, metavar="REPORT",
                        help="the complete suite's JUnit report (v2-full-python.xml)")
    parser.add_argument("--postgres", type=Path, required=True, metavar="REPORT",
                        help="the database-backed suite's JUnit report (postgres-python.xml)")
    parser.add_argument("--output", type=Path, default=DURATIONS_FILE)
    args = parser.parse_args(argv)
    data = {
        table: {name: round(seconds, 2) for name, seconds in sorted(file_durations(report).items())}
        for table, report in (("python", args.python), ("postgres", args.postgres))
    }
    args.output.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(data['python'])} python and {len(data['postgres'])} postgres files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
