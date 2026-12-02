"""Client-visible MCP regression checks."""
from __future__ import annotations

import json
from pathlib import Path

import mcp_client_view as client
import pytest

from azure_tenant_audit.resources import resolve_resource_path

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


def _scuba(control_id: str, *, product: str = "AAD") -> str:
    """A ScubaGear export as raw JSON text, so a JSON \\ud800 escape can be planted in it."""
    payload = {
        "MetaData": {"TenantId": TENANT, "Tool": "ScubaGear", "ToolVersion": "1.8.0", "TimestampZulu": TIME},
        "Results": {product: [{"GroupName": "Authentication", "Controls": [
            {"Control ID": control_id, "Requirement": "Require MFA.", "Result": "Pass"}]}]},
    }
    return json.dumps(payload).replace("SURROGATE", "\\ud800")


def _canonical(root: Path, name: str, raw: str) -> str:
    from auditex.external_assessments import import_assessment

    source = root / f"{name}-export.json"
    source.write_text(raw, encoding="utf-8")
    target = root / f"{name}.json"
    target.write_text(json.dumps(import_assessment("scubagear", source)), encoding="utf-8")
    return str(target)


def test_comparison_hides_server_paths_in_artifact_references(_root: Path) -> None:
    _canonical(_root, "a", _scuba("MS.AAD.3.1v1"))
    _canonical(_root, "b", _scuba("MS.AAD.3.1v1").replace("Pass", "Fail"))
    result = client.call(client.server(), "auditex_compare_external_assessments",
                         {"assessment_paths": ["a.json", "b.json"]})
    payload = client.payload(result)
    assert [row["artifact_path"] for row in payload["assessments"]] == ["a.json", "b.json"]
    check = payload["controls"][0]["assessments"][0]["checks"][0]
    assert check["canonical_ref"]["artifact_path"] == "a.json"
    assert str(_root) not in client.wire(result)
    assert str(resolve_resource_path("schemas").parent) not in client.wire(result)


@pytest.mark.parametrize("tool,args,field,expected", [
    ("auditex_contract_schema_manifest", {}, "schema_dir", "schemas"),
    ("auditex_contract_schema_manifest", {"schema_dir": "missing-schemas"}, "schema_dir", "missing-schemas"),
    ("auditex_list_collectors", {}, "path", "configs/collector-definitions.json"),
    ("auditex_list_collectors", {"config_path": "collectors.json"}, "path", "collectors.json"),
    ("auditex_list_collectors", {"config_path": "missing.json"}, "path", "missing.json"),
    ("auditex_list_collectors", {"config_path": "invalid.json"}, "path", "invalid.json"),
])
def test_resource_paths_hide_server_locations(_root: Path, tool: str, args: dict, field: str, expected: str) -> None:
    (_root / "collectors.json").write_text("{}", encoding="utf-8")
    (_root / "invalid.json").write_text("{", encoding="utf-8")
    result = client.call(client.server(), tool, args)
    if expected == "missing.json":
        assert result.isError and "Input is absent" in client.text(result)
        assert str(_root) not in client.wire(result)
        return
    payload = client.payload(result)
    assert payload[field] == expected
    assert any(citation["artifact_path"] == expected for citation in payload["citations"])
    assert str(_root) not in client.wire(result)
    assert str(resolve_resource_path("schemas").parent) not in client.wire(result)
