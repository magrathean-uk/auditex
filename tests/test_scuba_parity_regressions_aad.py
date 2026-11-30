"""Replay the AAD rows of the SCuBA parity regressions (plan D11): each row is a minimised tenant on which a triage
fix changed our verdict. ``was`` is the verdict before the fix; the row must now give ``expect``."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex.scubagear_export import assess_export_in_memory

ROWS = Path(__file__).parent / "fixtures" / "scuba-parity-regressions" / "aad.jsonl"


def _rows() -> list[dict]:
    return [json.loads(line) for line in ROWS.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_rows_are_well_formed():
    rows = _rows()
    assert rows and len({row["id"] for row in rows}) == len(rows)
    for row in rows:
        assert set(row) == {"id", "policy", "path", "source", "input", "expect", "was"}
        assert row["policy"].startswith("MS.AAD.") and row["path"] == "export"
        assert row["expect"] != row["was"]


@pytest.mark.parametrize("row", _rows(), ids=lambda row: row["id"])
def test_regression_row_replays(row):
    got = assess_export_in_memory(row["input"], policies=[row["policy"]])[row["policy"]]
    assert {"verdict": got["verdict"], "reason_code": got["reason_code"]} == row["expect"]
