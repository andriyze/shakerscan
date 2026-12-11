#!/usr/bin/env python3
"""Record a published version's source commit and image digests in the RELEASES.md ledger.

The ledger row is what the upgrade smoke reads to find its previous-stable baseline images and
what the runtime-hardening test asserts for ``install/STABLE_VERSION``. It used to be filled by a
separate hand-written pull request; for 2.0.1 that landed after the stable channel had already
moved, which left main with a stable version whose ledger row still said "pending". The stable
promotion workflow now records the row from ``release-image-lock.env`` on the GitHub Release in
the same ``release:`` commit that moves the channel.

Fail-closed rules:

* every ledger column must be present in the lock as ``repository@sha256:<digest>``;
* a row that already records different published digests for the version is never rewritten;
* a pending row is replaced, a missing row is inserted newest-first, an identical row is left as is.

With ``--notes-dir`` and ``--published`` the same commit also turns the release note's
``candidate prepared on `main``` status, and its line in the notes index, into
``published <date>``. Those lines were corrected by hand after 2.20.0 and 2.20.1 and were left
saying "candidate" for 2.20.2 and 2.20.3 after both were published.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_ledger import COLUMNS  # noqa: E402
from release_image_inventory import LOCK_KEYS  # noqa: E402

_IMAGE_REF = re.compile(r"^([a-z0-9][a-z0-9._/-]*)@(sha256:[0-9a-f]{64})$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CANDIDATE_STATUS = "candidate prepared on `main`"


class LedgerError(ValueError):
    pass


def parse_lock(text: str) -> dict[str, tuple[str, str]]:
    """Return {column: (repository, digest)} for every ledger image column in the lock."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    images: dict[str, tuple[str, str]] = {}
    for column, key in LOCK_KEYS.items():
        ref = values.get(key)
        if not ref:
            raise LedgerError(f"release-image-lock.env has no {key}")
        match = _IMAGE_REF.match(ref)
        if not match:
            raise LedgerError(f"{key} is not a repository@sha256 reference: {ref!r}")
        images[column] = (match.group(1), match.group(2))
    return images


def render_row(version: str, commit: str, images: dict[str, tuple[str, str]]) -> str:
    if not _VERSION.match(version):
        raise LedgerError(f"not a release version: {version!r}")
    if not _COMMIT.match(commit):
        raise LedgerError(f"not a 40-character commit: {commit!r}")
    cells = [version, f"`{commit}`"]
    for column in sorted(COLUMNS, key=COLUMNS.__getitem__):
        repository, digest = images[column]
        cells.append(f"`{repository}:{version}` (`{digest}`)")
    return "| " + " | ".join(cells) + " |"


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def record_row(ledger: str, version: str, commit: str, images: dict[str, tuple[str, str]]) -> tuple[str, str]:
    """Return (new ledger text, outcome) where outcome is recorded | replaced | unchanged."""
    row = render_row(version, commit, images)
    lines = ledger.splitlines(keepends=True)
    header_index = None
    for index, line in enumerate(lines):
        if line.startswith("| Version |"):
            header_index = index
            break
    if header_index is None or header_index + 1 >= len(lines) or not lines[header_index + 1].startswith("| ---"):
        raise LedgerError("RELEASES.md has no ledger table header")
    for index in range(header_index + 2, len(lines)):
        line = lines[index]
        if not line.startswith("|"):
            break
        cells = _cells(line)
        if cells[0] != version:
            continue
        if cells == _cells(row):
            return ledger, "unchanged"
        if any("sha256:" in cell for cell in cells[1:]):
            raise LedgerError(
                f"RELEASES.md already records different published digests for {version}; refusing to rewrite it"
            )
        lines[index] = row + "\n"
        return "".join(lines), "replaced"
    lines.insert(header_index + 2, row + "\n")
    return "".join(lines), "recorded"


def mark_published(notes_dir: Path, version: str, published: str) -> list[str]:
    """Turn the version's "candidate prepared" status into "published <date>"; return files changed.

    Only the status line of ``<version>.md`` and that version's line in ``README.md`` are touched,
    and only while they still say the note is a candidate: a note already marked published (or
    worded by hand) is left as it is, and so is the rest of each line.
    """
    if not _VERSION.match(version):
        raise LedgerError(f"not a release version: {version!r}")
    if not _DATE.match(published):
        raise LedgerError(f"not a YYYY-MM-DD publication date: {published!r}")
    prefixes = {
        notes_dir / f"{version}.md": f"**Status:** {_CANDIDATE_STATUS}",
        notes_dir / "README.md": f"- [`{version}.md`]({version}.md) — {_CANDIDATE_STATUS}",
    }
    changed: list[str] = []
    for path, prefix in prefixes.items():
        if not path.is_file():
            raise LedgerError(f"{path} does not exist")
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        for index, line in enumerate(lines):
            if line.startswith(prefix):
                lines[index] = prefix.replace(_CANDIDATE_STATUS, f"published {published}") + line[len(prefix):]
                path.write_text("".join(lines), encoding="utf-8")
                changed.append(str(path))
                break
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True, help="40-character source commit of the published release")
    parser.add_argument("--lock", required=True, help="release-image-lock.env from the GitHub Release")
    parser.add_argument("--ledger", default="RELEASES.md")
    parser.add_argument("--notes-dir", help="release notes directory whose status lines to mark published")
    parser.add_argument("--published", help="publication date (YYYY-MM-DD); required with --notes-dir")
    args = parser.parse_args(argv)
    if bool(args.notes_dir) != bool(args.published):
        parser.error("--notes-dir and --published go together")
    ledger_path = Path(args.ledger)
    try:
        images = parse_lock(Path(args.lock).read_text(encoding="utf-8"))
        text, outcome = record_row(ledger_path.read_text(encoding="utf-8"), args.version, args.commit, images)
        # Validate the notes before anything is written, so a refusal leaves no half-made commit.
        if args.notes_dir and not _DATE.match(args.published):
            raise LedgerError(f"not a YYYY-MM-DD publication date: {args.published!r}")
        if args.notes_dir:
            for name in (f"{args.version}.md", "README.md"):
                if not (Path(args.notes_dir) / name).is_file():
                    raise LedgerError(f"{Path(args.notes_dir) / name} does not exist")
    except (LedgerError, OSError) as error:
        print(f"record_release_ledger: {error}", file=sys.stderr)
        return 2
    if outcome != "unchanged":
        ledger_path.write_text(text, encoding="utf-8")
    print(f"{outcome} {args.version} in {ledger_path}")
    if args.notes_dir:
        for path in mark_published(Path(args.notes_dir), args.version, args.published):
            print(f"marked {args.version} published in {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
