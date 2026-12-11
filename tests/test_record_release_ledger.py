"""The stable promotion must record the ledger row itself, from the published image lock.

For 2.0.1 the row was a separate hand-written pull request that landed after the channel had
moved, so main briefly had a stable version whose ledger row still said "pending": the
runtime-hardening ledger assertion and the upgrade smoke's baseline lookup both break in that
window. These tests pin the recorder the workflow now runs in the same ``release:`` commit.
"""

from __future__ import annotations

import importlib.util
import re
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "a" * 64
COMMIT = "b" * 40


def _load():
    spec = importlib.util.spec_from_file_location(
        "record_release_ledger_under_test", ROOT / "scripts" / "record_release_ledger.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _lock(**overrides):
    values = {
        "SCANNER_IMAGE": f"shakerscan/shakerscan-scanner@{DIGEST}",
        "API_IMAGE": f"shakerscan/shakerscan-api@{DIGEST}",
        "UI_IMAGE": f"shakerscan/shakerscan-ui@{DIGEST}",
        "RUNTIME_MANIFEST_SHA256": "c" * 64,
    }
    values.update(overrides)
    return "\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n"


LEDGER = (
    "intro\n\n"
    "| Version | Git Commit | Scanner/Worker Image | API Image | UI Image |\n"
    "| --- | --- | --- | --- | --- |\n"
    "| 2.0.1 | pending candidate | pending | pending | pending |\n"
    f"| 2.0.0 | `{'d' * 40}` | `shakerscan/shakerscan-scanner:2.0.0` (`{DIGEST}`) | `shakerscan/shakerscan-api:2.0.0` (`{DIGEST}`)"
    f" | `shakerscan/shakerscan-ui:2.0.0` (`{DIGEST}`) |\n"
    "\nprose after the table\n"
)


def test_a_pending_row_is_replaced_from_the_lock_and_the_ledger_reads_it_back():
    recorder = _load()
    text, outcome = recorder.record_row(LEDGER, "2.0.1", COMMIT, recorder.parse_lock(_lock()))
    assert outcome == "replaced"
    assert "pending" not in text.splitlines()[4]
    # The consumer of the row is release_ledger.py: it must resolve every image from the new row.
    spec = importlib.util.spec_from_file_location("release_ledger_under_test", ROOT / "scripts" / "release_ledger.py")
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    for image in ("scanner", "api", "ui"):
        assert ledger.published_image("2.0.1", image, text).endswith(f"@{DIGEST}")
    assert f"| 2.0.1 | `{COMMIT}` |" in text
    assert "prose after the table" in text and "| 2.0.0 |" in text


def test_a_missing_row_is_inserted_newest_first():
    recorder = _load()
    text, outcome = recorder.record_row(LEDGER, "2.0.2", COMMIT, recorder.parse_lock(_lock()))
    assert outcome == "recorded"
    rows = [line for line in text.splitlines() if line.startswith("| 2.")]
    assert [row.split(" | ")[0] for row in rows] == ["| 2.0.2", "| 2.0.1", "| 2.0.0"]


def test_an_identical_row_is_left_alone_and_a_conflicting_row_is_refused():
    recorder = _load()
    once, _ = recorder.record_row(LEDGER, "2.0.1", COMMIT, recorder.parse_lock(_lock()))
    again, outcome = recorder.record_row(once, "2.0.1", COMMIT, recorder.parse_lock(_lock()))
    assert outcome == "unchanged" and again == once
    other = recorder.parse_lock(_lock(SCANNER_IMAGE="shakerscan/shakerscan-scanner@sha256:" + "e" * 64))
    with pytest.raises(recorder.LedgerError, match="refusing to rewrite"):
        recorder.record_row(once, "2.0.1", COMMIT, other)


def test_the_lock_must_carry_every_ledger_column_as_a_digest_reference():
    recorder = _load()
    with pytest.raises(recorder.LedgerError, match="no UI_IMAGE"):
        recorder.parse_lock(_lock(UI_IMAGE=None))
    with pytest.raises(recorder.LedgerError, match="not a repository@sha256"):
        recorder.parse_lock(_lock(UI_IMAGE="shakerscan/shakerscan-ui:2.0.1"))
    with pytest.raises(recorder.LedgerError, match="not a 40-character commit"):
        recorder.render_row("2.0.1", "abc", recorder.parse_lock(_lock()))


def test_the_cli_writes_the_ledger_and_fails_closed(tmp_path, capsys):
    recorder = _load()
    ledger = tmp_path / "RELEASES.md"
    ledger.write_text(LEDGER, encoding="utf-8")
    lock = tmp_path / "release-image-lock.env"
    lock.write_text(_lock(), encoding="utf-8")
    assert recorder.main(["--version", "2.0.1", "--commit", COMMIT, "--lock", str(lock), "--ledger", str(ledger)]) == 0
    assert "replaced 2.0.1" in capsys.readouterr().out
    assert f"`{COMMIT}`" in ledger.read_text(encoding="utf-8")
    lock.write_text(_lock(API_IMAGE=None), encoding="utf-8")
    assert recorder.main(["--version", "2.0.1", "--commit", COMMIT, "--lock", str(lock), "--ledger", str(ledger)]) == 2
    assert "no API_IMAGE" in capsys.readouterr().err


NOTE = "# ShakerScan 2.0.1\n\n**Status:** candidate prepared on `main`; follows 2.0.0.\nThe client is 0.0.1.\n"
INDEX = ("# Release notes index\n\n- [`2.0.1.md`](2.0.1.md) — candidate prepared on `main`; follows 2.0.0.\n"
         "- [`2.0.0.md`](2.0.0.md) — published 2026-01-01; first release.\n")


def _notes(tmp_path):
    notes = tmp_path / "releases"
    notes.mkdir()
    (notes / "2.0.1.md").write_text(NOTE, encoding="utf-8")
    (notes / "2.0.0.md").write_text("# 2.0.0\n\n**Status:** published 2026-01-01; first release.\n", encoding="utf-8")
    (notes / "README.md").write_text(INDEX, encoding="utf-8")
    return notes


def test_recording_a_release_marks_its_note_and_index_line_published(tmp_path, capsys):
    recorder = _load()
    ledger = tmp_path / "RELEASES.md"
    ledger.write_text(LEDGER, encoding="utf-8")
    lock = tmp_path / "release-image-lock.env"
    lock.write_text(_lock(), encoding="utf-8")
    notes = _notes(tmp_path)
    args = ["--version", "2.0.1", "--commit", COMMIT, "--lock", str(lock), "--ledger", str(ledger),
            "--notes-dir", str(notes), "--published", "2026-02-03"]
    assert recorder.main(args) == 0
    assert (notes / "2.0.1.md").read_text(encoding="utf-8") == NOTE.replace(
        "candidate prepared on `main`", "published 2026-02-03")
    assert (notes / "README.md").read_text(encoding="utf-8") == INDEX.replace(
        "candidate prepared on `main`", "published 2026-02-03")
    # Another version's note is untouched, and a second run changes nothing.
    assert "published 2026-01-01" in (notes / "2.0.0.md").read_text(encoding="utf-8")
    capsys.readouterr()
    assert recorder.main(args) == 0
    assert "marked" not in capsys.readouterr().out
    assert recorder.mark_published(notes, "2.0.1", "2026-09-09") == []


def test_a_bad_date_or_missing_note_writes_nothing(tmp_path, capsys):
    recorder = _load()
    ledger = tmp_path / "RELEASES.md"
    ledger.write_text(LEDGER, encoding="utf-8")
    lock = tmp_path / "release-image-lock.env"
    lock.write_text(_lock(), encoding="utf-8")
    notes = _notes(tmp_path)
    base = ["--version", "2.0.1", "--commit", COMMIT, "--lock", str(lock), "--ledger", str(ledger)]
    assert recorder.main([*base, "--notes-dir", str(notes), "--published", "yesterday"]) == 2
    (notes / "2.0.1.md").unlink()
    assert recorder.main([*base, "--notes-dir", str(notes), "--published", "2026-02-03"]) == 2
    assert "does not exist" in capsys.readouterr().err
    assert ledger.read_text(encoding="utf-8") == LEDGER
    assert (notes / "README.md").read_text(encoding="utf-8") == INDEX


def test_no_published_release_note_still_says_candidate():
    """A ledger version was published, so its note cannot still carry the status the promotion
    rewrites. Older notes with other hand-written wording are historical records and stay as is."""
    published = re.findall(r"^\| (\d+\.\d+\.\d+) \| `[0-9a-f]{40}` \|",
                           (ROOT / "RELEASES.md").read_text(encoding="utf-8"), re.M)
    assert published
    index = (ROOT / "docs" / "releases" / "README.md").read_text(encoding="utf-8")
    for version in published:
        note = ROOT / "docs" / "releases" / f"{version}.md"
        if not note.is_file():
            continue
        assert "**Status:** candidate prepared on `main`" not in note.read_text(encoding="utf-8"), version
        assert f"- [`{version}.md`]({version}.md) — candidate prepared on `main`" not in index, version


def test_the_stable_promotion_records_the_row_in_the_channel_commit():
    workflow = (ROOT / ".github" / "workflows" / "promote-stable.yml").read_text(encoding="utf-8")
    assert "scripts/record_release_ledger.py" in workflow
    prepare = workflow.index("Prepare the stable-channel pull request branch")
    tail = workflow[prepare:]
    assert tail.index("record_release_ledger.py") < tail.index("git commit")
    assert "git add RELEASES.md install/STABLE_VERSION docs/releases" in tail
    assert "--notes-dir docs/releases --published" in tail
    assert tail.index("--notes-dir docs/releases") < tail.index("git commit")
