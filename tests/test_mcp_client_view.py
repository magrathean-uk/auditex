"""Client-visible MCP regression checks."""
from __future__ import annotations

import json
from pathlib import Path

import mcp_client_view as client
import pytest

TENANT = "11111111-2222-4333-8444-555555555555"
TIME = "2026-10-18T10:00:00Z"


@pytest.fixture
def _root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("AUDITEX_MCP_ROOT", str(tmp_path))
    return tmp_path


def test_normalized_assessment_reports_auditex_counts_first(_root: Path) -> None:
    export = {"TenantId": TENANT, "CurrentVersion": "2.3.0", "ExecutedAt": TIME,
              "counts": {"checks": 999, "pass": 999},
              "Tests": [{"Id": "C1", "Title": "one", "Result": "Passed"},
                        {"Id": "C2", "Title": "two", "Result": "Failed"},
                        {"Id": "C3", "Title": "three", "Result": "Error"}]}
    path = _root / "counts.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    result = client.payload(client.call(client.server(), "auditex_normalize_external_assessment",
                                        {"source": "maester", "input_path": str(path)}))
    assert next(iter(result)) == "counts"
    assert result["counts"] == {"checks": 3, "pass": 1, "fail": 1, "other": 1}
