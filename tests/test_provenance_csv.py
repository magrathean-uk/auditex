"""The provenance record is read by filter, so a stray comma must not move text into the action column."""

import csv
from pathlib import Path

CSV_PATH = Path(__file__).resolve().parents[1] / "docs" / "provenance" / "provenance.csv"


def test_every_provenance_row_has_five_fields_and_a_known_action() -> None:
    with CSV_PATH.open(encoding="utf-8", newline="") as stream:
        header, *rows = csv.reader(stream)
    assert header[-1] == "action"
    assert [row for row in rows if len(row) != len(header) or row[-1] not in {"rewrite", "remove", "keep"}] == []
