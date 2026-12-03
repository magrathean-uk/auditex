from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex.answer_digest import admitted_assessment, digest_from_assessment
from auditex.cli import main
from azure_tenant_audit.scuba_assessment import (
    derive_explainer,
    policy_catalogue,
    validate_assessment,
)

TENANT = "11111111-1111-4111-8111-111111111111"


def _maester(path: Path) -> Path:
    path.write_text(json.dumps({
        "TenantId": TENANT,
        "CurrentVersion": "2.3.0",
        "ExecutedAt": "2026-10-18T10:00:00Z",
        "Tests": [{"Id": "MT.1001", "Title": "Synthetic control", "Result": "Failed", "Severity": "High", "Tag": []}],
    }), encoding="utf-8")
    return path


def test_import_command_preserves_input_and_writes_new_output(tmp_path, capsys):
    source = _maester(tmp_path / "source.json")
    original = source.read_bytes()
    output = tmp_path / "review" / "normalized.json"
    assert main(["assessment", "import", "--source", "maester", "--input", str(source), "--output", str(output)]) == 0
    assert source.read_bytes() == original
    normalized = json.loads(output.read_text())
    assert normalized["tenant_id"] == TENANT
    assert normalized["checks"][0]["status"] == "fail"
    assert normalized["provenance"]["input_sha256"]
    assert json.loads(capsys.readouterr().out)["output"] == str(output)
    # A second import must leave the existing review artifact untouched.
    saved = output.read_bytes()
    assert main(["assessment", "import", "--source", "maester", "--input", str(source), "--output", str(output)]) == 2
    assert output.read_bytes() == saved


def test_import_cannot_write_into_finalized_run(tmp_path, capsys):
    source = _maester(tmp_path / "source.json")
    run = tmp_path / "run"
    run.mkdir()
    (run / "run-manifest.json").write_text("{}")
    output = run / "reports" / "external.json"
    assert main(["assessment", "import", "--source", "maester", "--input", str(source), "--output", str(output)]) == 2
    assert not output.exists()
    assert "outside finalized" in capsys.readouterr().err


def test_import_rejects_conflicting_tenant_without_output(tmp_path, capsys):
    source = _maester(tmp_path / "source.json")
    output = tmp_path / "normalized.json"
    assert main(["assessment", "import", "--source", "maester", "--input", str(source), "--tenant-id", "22222222-2222-4222-8222-222222222222", "--output", str(output)]) == 2
    assert not output.exists()
    assert capsys.readouterr().err


def test_source_catalogue_is_pinned_and_offline(capsys):
    assert main(["assessment", "sources"]) == 0
    catalogue = json.loads(capsys.readouterr().out)
    assert catalogue["tenant_access"] is False
    assert catalogue["external_execution"] is False
    sources = catalogue["sources"]
    assert {row["id"] for row in sources if row["import_supported"]} == {"maester", "scubagear", "monkey365"}
    assert all(len(row["revision"]) == 40 for row in sources)


@pytest.mark.parametrize("selection", [[], ["--policies", "MS.SECURITYSUITE.5.2v1"]])
def test_manual_retention_assessment_with_no_tenant_evidence(tmp_path, capsys, selection):
    (tmp_path / "run-manifest.json").write_text('{"run_id":"synthetic-retention"}')
    assert main(["assess", str(tmp_path), *selection]) == 0
    result = json.loads(capsys.readouterr().out)
    assert json.loads((tmp_path / "model_assessment.json").read_text()) == result
    assert result["schema_version"] == "2026-11-27"
    assert result["baseline"] == "cisa-scuba-m365-v3.9.1"
    assert result["totals"] == {
        "answered": 0, "unknown": 1 if selection else 103, "invalid": 0, "skipped": 0,
        "rule_answered": 1 if selection else 103, "scope_narrowed": 0,
    }
    rows = [row for row in result["policies"] if row["policy_id"] == "MS.SECURITYSUITE.5.2v1"]
    assert len(rows) == 1
    row = rows[0]
    assert row["rule_precheck"] == {
        "class": "value_rule", "rule_id": "MS.SECURITYSUITE.5.2v1.manual_only",
        "cell": "manual_check", "reason_code": "data_unavailable_manual_check",
        "reason_text": "Data unavailable: audit log retention requires manual confirmation.",
        "section": [], "field": None, "value": None,
    }
    assert row["claims"] == [
        {"id": "requirement_met", "status": "unknown", "value": None, "evidence_ids": ["e0"]},
        {"id": "policy_criticality", "status": "confirmed", "value": "Shall", "evidence_ids": ["e0"]},
    ]
    assert row["limitations"] == []
    assert row["recommendations"] == ["review_policy_against_baseline_text"]
    assert row["comparison"] == {
        "baseline_status": None, "baseline_match": "none", "model_status": None, "result": "not_assessed",
    }
    assert row["explainer"]["evidence_refs"] == ["e0"]
    assert row["explainer"]["remediation_steps"] == [
        "Confirm that audit logs are searchable for at least three months.",
        "Confirm that audit logs are retrievable for at least twelve months.",
    ]
    assert derive_explainer(row) == row["explainer"]
    validate_assessment(result)


def test_manual_extension_preserves_original_rows_and_older_assessment(tmp_path, capsys):
    (tmp_path / "run-manifest.json").write_text('{"run_id":"synthetic-history"}')
    original_ids = list(policy_catalogue()["policies"])
    assert len(original_ids) == 102
    assert main(["assess", str(tmp_path), "--policies", ",".join(original_ids)]) == 0
    older = json.loads(capsys.readouterr().out)
    assert older["schema_version"] == "2026-11-22"
    assert older["totals"] == {
        "answered": 0, "unknown": 102, "invalid": 0, "skipped": 0, "rule_answered": 102, "scope_narrowed": 0,
    }
    assert admitted_assessment(tmp_path) == older
    assert main(["assess", str(tmp_path)]) == 0
    current = json.loads(capsys.readouterr().out)
    assert admitted_assessment(tmp_path) == current
    assert [row for row in current["policies"] if row["policy_id"] != "MS.SECURITYSUITE.5.2v1"] == older["policies"]
    assert current["projection"]["sections"] == older["projection"]["sections"]
    for result in (older, current):
        assert digest_from_assessment(result)["catalogue"] == {"policies": 102, "assessed": 102}


@pytest.mark.parametrize("manifest", ["{", "null", "[]", "{}", '{"run_id":null}', '{"run_id":""}', '{"run_id":42}'])
def test_manual_assessment_rejects_malformed_manifest(tmp_path, capsys, manifest):
    (tmp_path / "run-manifest.json").write_text(manifest)
    assert main(["assess", str(tmp_path), "--policies", "MS.SECURITYSUITE.5.2v1"]) == 2
    error = capsys.readouterr().err
    assert error in {"Refusing run-dir: unsafe input.\n", "Assessment failed: Run manifest requires a run_id\n"}
    assert not (tmp_path / "model_assessment.json").exists()
