"""Client-visible MCP regression checks."""
from __future__ import annotations

import json
import sys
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


def test_client_never_receives_host_paths_in_success_or_errors(_root: Path) -> None:
    from auditex.mcp_registry import register_fastmcp_tools

    (_root / "bad.json").write_text("[]", encoding="utf-8")
    result = client.call(client.server(), "auditex_compare_external_assessments", {"assessment_paths": ["bad.json"]})
    assert result.isError
    assert client.text(result) == "Error executing tool auditex_compare_external_assessments: Assessment artifact must be a JSON object: bad.json"

    existing = _root.parent / "existing-host-file"
    existing.touch()

    def handler(out_dir: str, sample_path: str = "", tenant_name: str = "sample") -> dict:
        return {"log": f"wrote {out_dir}/report.json using {sys.prefix}/bin/python", "relative": "reports/file.json",
                "existing": str(existing), "identifier": "/Sales", "url": "https://example.com/path"}

    server = client.bare_server()
    register_fastmcp_tools(server, {"auditex_run_offline_validation": handler}, include_active=True)
    result = client.call(server, "auditex_run_offline_validation", {"out_dir": "offline"})
    assert client.payload(result) == {"log": "wrote offline/report.json using [host path]", "relative": "reports/file.json",
                                      "existing": "[host path]", "identifier": "/Sales", "url": "https://example.com/path"}


def test_active_tool_page_is_rejected_before_handler_runs(_root: Path) -> None:
    from auditex.mcp_registry import register_fastmcp_tools

    calls = []

    def handler(out_dir: str, sample_path: str = "", tenant_name: str = "sample") -> dict:
        calls.append(1)
        return {"log": "x" * 100000}

    server = client.bare_server()
    register_fastmcp_tools(server, {"auditex_run_offline_validation": handler}, include_active=True)
    first = client.call(server, "auditex_run_offline_validation", {"out_dir": "offline"})
    assert client.payload(first)["result_truncated"]
    second = client.call(server, "auditex_run_offline_validation", {"out_dir": "offline", "result_page": 2})
    assert second.isError
    assert client.text(second) == "Paging is unavailable for active tools"
    assert calls == [1]
    for key in ("page", "page_size", "cursor", "offset"):
        result = client.call(server, "auditex_run_offline_validation", {"out_dir": "offline", key: 2})
        assert result.isError
        assert client.text(result) == "Paging is unavailable for active tools"
    unknown = client.call(server, "auditex_run_offline_validation", {"out_dir": "offline", "starting_after": "x"})
    assert unknown.isError
    assert client.text(unknown) == "Invalid arguments for active tool"
    assert calls == [1]


def test_sdk_error_scrubs_host_paths(_root: Path) -> None:
    result = client.call(client.server(), sys.executable + "/unknown", {})
    assert result.isError
    assert client.text(result) == "Unknown tool: [host path]"


def test_summary_advertises_only_released_tenant_text_paths(_root: Path) -> None:
    from auditex.mcp_registry import register_fastmcp_tools

    def handler(run_dir: str) -> dict:
        return {"status": "ok"}

    server = client.bare_server()
    register_fastmcp_tools(server, {"auditex_summarize_run": handler})
    result = client.payload(client.call(server, "auditex_summarize_run", {"run_dir": "."}))
    assert result["tenant_text_paths"] == ["/action_plan/*/id", "/action_plan/*/title", "/metadata/risk/top_open_findings/**"]


def test_real_offline_validation_hides_host_paths(_root: Path) -> None:
    import sys

    result = client.call(client.server(include_active=True), "auditex_run_offline_validation",
                         {"tenant_name": "sample", "out_dir": "offline"})
    assert not result.isError
    assert str(_root) not in client.wire(result)
    assert sys.executable not in client.wire(result)


def test_truncated_summary_preserves_pointers_and_verdicts(_root: Path) -> None:
    from auditex.mcp_registry import register_fastmcp_tools

    def handler(run_dir: str) -> dict:
        return {"counts": {"checks": 2, "passed": 1},
                "summary": {"sources": [{"json_pointer": "/identity/organization/value/0/id"}]},
                "details": ["x" * 1000 for _ in range(200)]}

    server = client.bare_server()
    register_fastmcp_tools(server, {"auditex_summarize_run": handler})
    result = client.payload(client.call(server, "auditex_summarize_run", {"run_dir": "."}))
    assert result["result_verdicts"]["/counts/checks"] == 2
    assert result["result_verdicts"]["/counts/passed"] == 1
    assert result["summary"]["sources"][0]["json_pointer"] == "/identity/organization/value/0/id"
    assert result["result_truncated"]["cuts"][0]["pointer"] == "/details"
