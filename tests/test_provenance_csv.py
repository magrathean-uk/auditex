"""The provenance record is read by filter, so a stray comma must not move text into the action column."""

import csv
from pathlib import Path

CSV_PATH = Path(__file__).resolve().parents[1] / "docs" / "provenance" / "provenance.csv"


def test_every_provenance_row_has_five_fields_and_a_known_action() -> None:
    with CSV_PATH.open(encoding="utf-8", newline="") as stream:
        header, *rows = csv.reader(stream)
    assert header == ["file/module", "source repo", "license", "copied vs inspired", "action"]
    assert len(rows) == 56
    assert all(len(row) == 5 for row in rows)
    assert {row[4] for row in rows} == {"rewrite", "remove", "keep"}


def test_every_modified_vendored_file_is_marked_and_named_in_the_notices() -> None:
    """The notices said that one file was modified when it was two."""
    root = Path(__file__).resolve().parents[1]
    vendor = root / "tenant-bootstrap" / "vendor" / "microsoft-skills"
    marked = {
        path.relative_to(vendor).as_posix() for path in vendor.rglob("*")
        if path.is_file() and "Modified by MAGRATHEAN UK LTD" in path.read_text(encoding="utf-8")
    }
    assert marked == {
        f"skills/mcp-builder/scripts/{name}" for name in ("connections.py", "evaluation.py", "requirements.txt")
    }
    for notice in (root / "NOTICE", root / "docs" / "legal" / "third-party-notices.md", vendor / "MANIFEST.md"):
        text = notice.read_text(encoding="utf-8")
        assert all(name.rpartition("mcp-builder/")[2] in text for name in marked), notice.name
        assert "anthropics/skills" in text and "mcp-builder/LICENSE.txt" in text, notice.name
