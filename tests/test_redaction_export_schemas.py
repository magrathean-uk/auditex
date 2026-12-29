"""Shareable exporters retain their published formats after D3 redaction."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from gate_support import finding, offline_run, set_pack_findings
from test_sarif_oscal_exports import _schema_errors, oscal_validator, sarif_validator  # noqa: F401


@pytest.mark.parametrize("format_name", ["oscal", "sarif"])
def test_shareable_export_redacts_guid_and_validates_schema(
    tmp_path: Path, request: pytest.FixtureRequest, format_name: str,
) -> None:
    from auditex.exporters import run_exporter
    from azure_tenant_audit.output_redaction import pseudonym, read_pseudonym_key

    guid = "00000000-0000-4000-8000-123456789abc"
    run = offline_run(tmp_path, format_name)
    rule_id = "identity.global_admin_singleton"
    set_pack_findings(run, [{**finding("finding-1", rule_id=rule_id), "title": f"Fix {guid}"}])
    key = read_pseudonym_key(run)
    assert key is not None
    output = tmp_path / f"{format_name}.json"
    run_exporter(name=format_name, run_dir=str(run), output_path=str(output))
    text = output.read_text(encoding="utf-8")
    assert guid not in text
    document = json.loads(text)
    if format_name == "sarif":
        (result,) = document["runs"][0]["results"]
        assert result["ruleId"] == rule_id
        title = result["message"]["text"]
    else:
        (result,) = document["assessment-results"]["results"][0]["findings"]
        assert {"name": "auditex.rule_id", "value": rule_id} in result["props"]
        title = result["title"]
    assert title.startswith("Fix ")
    assert pseudonym(key, guid) in title
    validator = request.getfixturevalue(f"{format_name}_validator")
    assert _schema_errors(validator, document) == []
