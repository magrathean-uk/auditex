from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from azure_tenant_audit import guarded_io, run_files
from azure_tenant_audit.output import AuditWriter


def test_writer(tmp_path: Path):
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="baseline")
    payload = {"value": [{"id": "1"}]}
    raw_path = writer.write_raw("identity", payload)
    writer.log_event("test.event", "writer test")
    writer.write_index_records(
        [
            {"collector": "identity", "name": "users", "type": "graph", "status": "ok", "item_count": 1},
            {"collector": "identity", "name": "groups", "type": "graph", "status": "ok", "item_count": 2},
        ]
    )
    writer.write_summary(
        {
            "name": "identity",
            "status": "ok",
            "item_count": 1,
            "message": "ok",
            "coverage_rows": 2,
        }
    )
    writer.write_summary(
        {
            "name": "mail",
            "status": "partial",
            "item_count": 0,
            "message": "partial",
            "coverage_rows": 0,
        }
    )
    writer.write_bundle(
        {
            "collectors": ["identity"],
            "duration_seconds": 1.2,
            "overall_status": "partial",
            "collector_preset": "identity-only",
            "waiver_path": "configs/waivers.json",
            "session_context": {"user_principal_name": "admin@contoso.com"},
            "sample_truncated": True,
        }
    )

    assert raw_path.exists()
    assert (writer.run_dir / "run-manifest.json").exists()
    assert (writer.run_dir / "summary.json").exists()
    assert (writer.run_dir / "audit-log.jsonl").exists()
    assert (writer.run_dir / "audit-command-log.jsonl").exists()
    assert (writer.run_dir / "audit-debug.log").exists()
    assert (writer.run_dir / "coverage.json").exists()
    assert (writer.run_dir / "index" / "coverage.jsonl").exists()
    assert (writer.run_dir / "session-context.json").exists()
    manifest = json.loads((writer.run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "2026-04-21"
    assert re.match(r"^\d{4}-\d{2}-\d{2}T", manifest["created_utc"])
    assert manifest["collector_preset"] == "identity-only"
    assert manifest["waiver_path"] == "configs/waivers.json"
    assert manifest["assurance"]["grade"] == "usable"
    assert manifest["assurance"]["sample_truncated"] is True
    surfaces = {row["surface"]: row for row in manifest["surface_coverage"]}
    assert surfaces["identity"]["status"] == "complete"
    assert surfaces["mail"]["status"] == "partial"
    assert manifest["coverage_gaps"] == [
        {
            "surface": "mail",
            "status": "partial",
            "severity": "medium",
            "collectors": ["mail"],
            "error_classes": [],
            "unread_collectors": [{"collector": "mail", "status": "partial", "error_classes": []}],
            "message": "mail coverage is partial; affected collectors: mail",
        }
    ]
    assert "summary.json" in manifest["artifacts"]
    assert "summary.md" in manifest["artifacts"]
    summary = json.loads((writer.run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["assurance"]["grade"] == "usable"
    assert summary["surface_coverage"] == manifest["surface_coverage"]
    assert summary["coverage_gaps"] == manifest["coverage_gaps"]
    assert manifest["provider_scorecard"]["score"] == 80
    assert manifest["provider_scorecard"]["surfaces"][0]["surface"] == "identity"
    assert summary["provider_scorecard"] == manifest["provider_scorecard"]

    json_lines = (writer.run_dir / "audit-log.jsonl").read_text(encoding="utf-8").splitlines()
    assert any('"run.completed"' in line for line in json_lines)


def test_checkpoint_round_trip_preserves_collectors_and_operations(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="checkpoint")

    writer.write_checkpoint(
        "identity",
        {
            "status": "ok",
            "item_count": 7,
            "message": "identity complete",
            "error": None,
            "error_class": None,
        },
    )
    writer.write_export_checkpoint(
        "purview",
        "auditLogJobs",
        status="ok",
        item_count=12,
        message="export complete",
        extra={"summary_path": "raw/purview/auditLogJobs/summary.json"},
    )

    checkpoint_payload = json.loads((writer.run_dir / "checkpoints" / "checkpoint-state.json").read_text(encoding="utf-8"))
    assert checkpoint_payload["collectors"]["identity"]["status"] == "ok"
    assert checkpoint_payload["collectors"]["identity"]["item_count"] == 7
    assert checkpoint_payload["operations"]["purview"]["auditLogJobs"]["status"] == "ok"
    assert checkpoint_payload["operations"]["purview"]["auditLogJobs"]["summary_path"] == "raw/purview/auditLogJobs/summary.json"

    reloaded = AuditWriter(tmp_path, tenant_name="acme", run_dir=writer.run_dir)
    assert reloaded.load_collector_checkpoint_state()["identity"]["item_count"] == 7
    assert reloaded.load_operation_checkpoint_state()["purview"]["auditLogJobs"]["item_count"] == 12


@pytest.mark.parametrize(
    ("state", "expected_reads"),
    [("fresh", ["bounded"]), ("interrupted", ["raw", "bounded"]), ("resumed", ["bounded"])],
)
def test_writer_reuses_checkpoint_reads_with_the_same_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, expected_reads: list[str],
) -> None:
    tenant_id = "00000000-0000-4000-8000-000000000001"
    created = "2025-02-03T09:10:11+00:00"
    run_dir = None
    if state != "fresh":
        writer = AuditWriter(tmp_path, tenant_name="acme", run_name="read-count", tenant_id=tenant_id)
        writer.write_checkpoint("identity", {"status": "ok", "item_count": 7})
        writer.write_export_checkpoint("purview", "auditLogJobs", status="ok", item_count=12, message="export complete")
        checkpoint = json.loads(writer.checkpoint_state_path.read_text(encoding="utf-8"))
        checkpoint["collectors"]["identity"]["ts_utc"] = created
        writer.checkpoint_state_path.write_text(json.dumps(checkpoint), encoding="utf-8")
        if state == "resumed":
            writer.write_bundle({"tenant_id": tenant_id, "collectors": [], "overall_status": "partial", "mode": "azure_cli"})
        run_dir = writer.run_dir
        writer.release_run_lock()

    reads: list[str] = []
    raw_read = guarded_io.read_guarded_bytes
    bounded_read = run_files.read_run_file

    def count_raw(path: str | Path, **kwargs: Any) -> bytes:
        if Path(path).name == "checkpoint-state.json":
            reads.append("raw")
        return raw_read(path, **kwargs)

    def count_bounded(directory: str | Path, relative: str | Path, **kwargs: Any) -> bytes:
        if Path(relative).name == "checkpoint-state.json":
            reads.append("bounded")
        return bounded_read(directory, relative, **kwargs)

    monkeypatch.setattr(guarded_io, "read_guarded_bytes", count_raw)
    monkeypatch.setattr(run_files, "read_run_file", count_bounded)
    reloaded = AuditWriter(tmp_path, tenant_name="acme", run_name="read-count", run_dir=run_dir, tenant_id=tenant_id)

    assert reads == expected_reads
    if state == "fresh":
        assert reloaded.load_checkpoint_state() == {"collectors": {}, "operations": {}}
    else:
        assert reloaded._manifest["created_utc"] == created
        assert reloaded.load_collector_checkpoint_state()["identity"]["item_count"] == 7
        assert reloaded.load_operation_checkpoint_state()["purview"]["auditLogJobs"]["item_count"] == 12


def test_writer_resumes_a_legacy_flat_checkpoint_without_a_manifest(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="legacy")
    created = "2025-02-03T09:10:11+00:00"
    collector = {"status": "ok", "item_count": 7, "ts_utc": created}
    writer.checkpoint_state_path.write_text(json.dumps({"identity": collector}), encoding="utf-8")
    writer.release_run_lock()

    reloaded = AuditWriter(tmp_path, tenant_name="acme", run_dir=writer.run_dir)

    assert reloaded.load_checkpoint_state() == {"collectors": {"identity": collector}, "operations": {}}
    assert reloaded._manifest["created_utc"] == created


def test_run_manifest_schema_documents_assurance_coverage_fields() -> None:
    schema = json.loads(Path("schemas/run_manifest.schema.json").read_text(encoding="utf-8"))

    properties = schema["properties"]
    assert {"assurance", "surface_coverage", "coverage_gaps", "provider_scorecard", "data_handling_path", "api_inventory_path"}.issubset(properties)


def test_summary_schema_accepts_an_optional_string_partial_workload_notice() -> None:
    schema = json.loads(Path("schemas/summary.schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    summary = {"schema_version": "2026-04-21", "tenant_name": "constructed", "run_id": "constructed",
               "overall_status": "partial", "collectors": []}
    validator.validate(summary)
    validator.validate({**summary, "partial_workload_notice": "Incomplete: dns_posture"})
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({**summary, "partial_workload_notice": ["dns_posture"]})


@pytest.mark.parametrize("metadata", [None, {"supplied": False},
    {"supplied": True, "count": 1, "hmac_sha256": "a" * 64}])
def test_run_manifest_schema_accepts_optional_sensitive_users(metadata) -> None:
    schema = json.loads(Path("schemas/run_manifest.schema.json").read_text())
    manifest = {"schema_version": "2026-04-21", "tenant_name": "constructed", "run_id": "constructed",
                "overall_status": "ok", "mode": "offline", "auditor_profile": "global-reader",
                "selected_collectors": [], "artifacts": [], "evidence_db_path": "index/evidence.sqlite",
                "ai_context_path": "ai_context.json", "validation_path": "validation.json"}
    if metadata is not None:
        manifest["operator_inputs"] = {"sensitive_users": metadata}
    jsonschema.Draft202012Validator(schema).validate(manifest)


def test_run_manifest_schema_defines_sensitive_users_hmac_pattern() -> None:
    schema = json.loads(Path("schemas/run_manifest.schema.json").read_text())
    properties = schema["properties"]["operator_inputs"]["properties"]["sensitive_users"]["properties"]
    assert properties["hmac_sha256"]["type"] == "string"
    assert properties["hmac_sha256"]["pattern"] == "^[0-9a-f]{64}$"
    assert properties["supplied"]["type"] == "boolean"
    assert properties["count"] == {"type": "integer", "minimum": 1}
    assert "sha256" not in properties


@pytest.mark.parametrize("metadata", [
    {}, {"supplied": "true"}, {"supplied": True},
    {"supplied": True, "count": 0, "hmac_sha256": "a" * 64},
    {"supplied": True, "count": -1, "hmac_sha256": "a" * 64},
    {"supplied": True, "count": 1.5, "hmac_sha256": "a" * 64},
    {"supplied": True, "count": True, "hmac_sha256": "a" * 64},
    {"supplied": True, "count": 1, "hmac_sha256": "A" * 64},
    {"supplied": True, "count": 1, "hmac_sha256": "g" * 64},
    {"supplied": True, "count": 1, "hmac_sha256": "a" * 63},
    {"supplied": True, "count": 1, "hmac_sha256": "a" * 65},
    {"supplied": True, "count": 1, "hmac_sha256": 123},
    {"supplied": True, "count": 1, "sha256": "a" * 64},
    {"supplied": False, "count": 2, "hmac_sha256": "a" * 64},
])
def test_run_manifest_schema_rejects_malformed_sensitive_users(metadata) -> None:
    schema = json.loads(Path("schemas/run_manifest.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema["properties"]["operator_inputs"])
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({"sensitive_users": metadata})


def test_writer_promotes_coverage_gaps_into_report_pack(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="coverage-gap-report")
    writer.write_summary({"name": "google_reports", "status": "failed", "item_count": 0, "error_class": "unauthorized_client"})
    writer.write_report_pack(
        {
            "schema_version": "2026-04-21",
            "summary": {"tenant_name": "acme", "overall_status": "partial", "finding_count": 0, "risk": {"score": 0, "grade": "clean"}},
            "findings": [],
            "action_plan": [],
            "evidence_paths": [],
        }
    )
    writer.write_bundle(
        {
            "duration_seconds": 1,
            "overall_status": "partial",
            "mode": "offline",
            "auditor_profile": "google-workspace",
            "platform": "google_workspace",
            "selected_collectors": ["google_reports"],
            "evidence_db_path": "index/evidence.sqlite",
            "ai_context_path": "ai_context.json",
            "validation_path": "validation.json",
        }
    )

    report_pack = json.loads((writer.run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    assert report_pack["summary"]["coverage_gap_count"] == 1
    assert report_pack["summary"]["risk"]["coverage_gap_weight"] == 4
    assert report_pack["action_plan"][0]["id"] == "coverage_gap:audit_logs"


def test_write_checkpoint_serializes_collectors_map_directly(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="checkpoint-shape")

    writer.write_checkpoint(
        "identity",
        {
            "status": "ok",
            "item_count": 3,
            "message": "done",
            "error": None,
            "error_class": None,
        },
    )

    checkpoint_payload = json.loads((writer.run_dir / "checkpoints" / "checkpoint-state.json").read_text(encoding="utf-8"))
    assert checkpoint_payload["collectors"]["identity"]["status"] == "ok"
    assert checkpoint_payload["collectors"]["identity"]["item_count"] == 3
    assert "collectors" not in checkpoint_payload["collectors"]


def _summary_md(tmp_path: Path, metadata: dict, collectors: list[dict]) -> str:
    writer = AuditWriter(tmp_path, tenant_name="acme", run_name="summary-lead")
    for row in collectors:
        writer.write_summary(row)
    writer.write_bundle({"duration_seconds": 1, "mode": "offline", "platform": "google_workspace",
                         "selected_collectors": ["google_reports"], **metadata})
    return (writer.run_dir / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(("recorded", "expected"), [(None, "fallback"), ("", "fallback"), (" \t", "fallback"), ("old-id", "old-id")])
def test_resumed_writer_keeps_one_run_id_across_all_recorded_surfaces(tmp_path: Path, recorded, expected: str) -> None:
    original = AuditWriter(tmp_path, tenant_name="acme", run_name="fallback")
    original.write_bundle({"mode": "live", "overall_status": "ok"})
    manifest_path = original.run_dir / "run-manifest.json"
    prior = json.loads(manifest_path.read_text(encoding="utf-8"))
    if recorded is None:
        prior.pop("run_id")
    else:
        prior["run_id"] = recorded
    manifest_path.write_text(json.dumps(prior), encoding="utf-8")
    original.release_run_lock()

    resumed = AuditWriter(tmp_path, tenant_name="acme", run_dir=original.run_dir)
    resumed.write_checkpoint("identity", {"status": "ok", "item_count": 1})
    resumed.write_bundle({"mode": "live", "overall_status": "ok"})

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    summary = json.loads((resumed.run_dir / "summary.json").read_text(encoding="utf-8"))
    checkpoint = json.loads(resumed.checkpoint_state_path.read_text(encoding="utf-8"))
    assert resumed.run_id == manifest["run_id"] == summary["run_id"] == checkpoint["run_id"] == expected
    assert manifest["created_utc"] == prior["created_utc"]


def test_summary_md_leads_with_outcome_contract_and_gaps_above_the_register(tmp_path: Path) -> None:
    text = _summary_md(
        tmp_path, {"overall_status": "partial", "contract_status": "valid"},
        [{"name": "google_reports", "status": "failed", "item_count": 0, "error_class": "unauthorized_client"}],
    )
    lines = text.splitlines()

    assert lines[0] == "# Audit Summary"
    assert lines[1].startswith("- Outcome: PARTIAL")
    assert "- Contract: valid" in lines
    assert any(line.startswith("- Evidence date: ") for line in lines)
    assert any(line.startswith("- Coverage gaps: ") and not line.endswith(": 0") for line in lines)
    assert text.index("- Coverage gaps:") < text.index("| Collector |") < text.index("## Coverage Gaps")


def test_summary_md_outcomes_stay_distinct_and_missing_status_is_explicit(tmp_path: Path) -> None:
    ok = _summary_md(tmp_path / "a", {"overall_status": "ok", "contract_status": "valid"}, [])
    invalid = _summary_md(tmp_path / "b", {"overall_status": "ok", "contract_status": "invalid", "contract_issue_count": 2}, [])
    missing = _summary_md(tmp_path / "c", {}, [])

    assert "- Outcome: Complete" in ok
    assert "- Outcome: INVALID" in invalid and "invalid (2 issues; see validation.json)" in invalid
    # write_bundle defaults a missing status to partial, so an absent contract result is the explicit part.
    assert "- Contract: not recorded" in missing


def test_summary_md_cell_with_pipe_and_line_break_stays_in_its_own_row(tmp_path: Path) -> None:
    text = _summary_md(
        tmp_path, {"overall_status": "ok", "contract_status": "valid"},
        [{"name": "a", "status": "ok", "item_count": 1, "message": "left | right\nsecond line"},
         {"name": "b", "status": "ok", "item_count": 2, "message": "fine"}],
    )
    rows = [line for line in text.splitlines() if line.startswith("| a ") or line.startswith("| b ")]

    assert len(rows) == 2
    assert "left \\| right&lt;U+000A>second line" in rows[0]
    assert rows[0].count(" | ") + 1 >= 4


def test_summary_cell_matches_the_report_cell_formatting() -> None:
    from auditex.reporting import markdown_inline
    from azure_tenant_audit.output import summary_cell

    for sample in ["a|b", "x\ny", "[link](u)", "<b>&amp;", "ms.aad‮1", "back\\slash|"]:
        assert summary_cell(sample) == markdown_inline(sample)


def test_summary_lists_five_gaps_and_counts_the_rest() -> None:
    from azure_tenant_audit.output import summary_outcome_lines

    gaps = [{"severity": "high", "message": f"gap {i}"} for i in range(8)]
    lines = summary_outcome_lines({"overall_status": "partial", "contract_status": "valid"}, gaps)

    assert "- Coverage gaps: 8" in lines
    assert sum(1 for line in lines if line.startswith("  - high")) == 5
    assert "  - and 3 more in the Coverage Gaps section below" in lines
