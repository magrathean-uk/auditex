"""M18-T03d: a tampered run bundle from the hostman fuzz campaign is reported invalid, never a crash.

Each case is the minimised shape behind one bundle_verify crash, planted in a fresh offline replay of a shipped
sample. The validator must name the bad file (``valid: false``) and the bundle readers must read what they can.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from auditex.run_bundle import RunBundle
from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.contracts import build_validation_report
from azure_tenant_audit.evidence_db import load_run_index_summary

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample_audit_bundle" / "sample_result.json"


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("template")
    assert run_offline(SAMPLE, out, "contoso", "r") == 0
    run = out / "contoso-r"
    assert build_validation_report(run_dir=run, read_only=True)["valid"] is True
    return run


@pytest.fixture
def run(template: Path, tmp_path: Path) -> Path:
    copy = tmp_path / "run"
    shutil.copytree(template, copy, symlinks=True)
    return copy


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def _codes(run: Path) -> set[str]:
    report = build_validation_report(run_dir=run, read_only=True)
    assert report["valid"] is False
    return {issue["code"] for issue in report["issues"]}


def _manifest_file(run: Path, field: str) -> Path:
    return run / _load(run / "run-manifest.json")[field]


# ---- contracts.py _validate_audit_plan: quality gate status that is not a string ---------------------------------


@pytest.mark.parametrize("status", [{"complete": True}, ["complete"]])
def test_audit_plan_quality_gate_status_that_is_not_text_is_invalid(run: Path, status: Any) -> None:
    path = _manifest_file(run, "audit_plan_path")
    plan = _load(path)
    plan["quality_gate"] = {**plan["quality_gate"], "status": status}
    _dump(path, plan)

    assert "invalid_audit_plan_quality_gate" in _codes(run)


# ---- contracts.py _validate_api_inventory: observed calls that are not a list ------------------------------------


@pytest.mark.parametrize("calls", [7, 2.5, True, {"method": "GET"}])
def test_api_inventory_observed_calls_that_are_not_a_list_are_invalid(run: Path, calls: Any) -> None:
    path = _manifest_file(run, "api_inventory_path")
    inventory = _load(path)
    inventory["observed_calls"] = calls
    _dump(path, inventory)

    assert "invalid_api_inventory_shape" in _codes(run)


# ---- The finding register and the report pack each validate their findings. -------------------------------------


@pytest.mark.parametrize("findings, details", [(7, "findings_not_list"), (2.5, "findings_not_list"),
                                                (True, "findings_not_list"), ([7], {"row_index": 0})])
@pytest.mark.parametrize("proof", ["existing", "absent", "null", "empty", "invalid"])
def test_report_pack_findings_are_validated_independently(run: Path, findings: Any, details: Any, proof: str) -> None:
    path = run / "reports" / "report-pack.json"
    pack = _load(path)
    assert isinstance(pack.get("proof_table"), list)
    if proof == "absent":
        del pack["proof_table"]
    elif proof != "existing":
        pack["proof_table"] = {"null": None, "empty": [], "invalid": 7}[proof]
    pack["findings"] = findings
    _dump(path, pack)

    report = build_validation_report(run_dir=run, read_only=True)
    assert report["valid"] is False
    assert {"code": "invalid_report_pack_findings", "severity": "error", "path": "reports/report-pack.json",
            "details": details} in report["issues"]
    assert any(issue["code"] == "invalid_report_proof_table" for issue in report["issues"]) == (proof == "invalid")


def test_report_pack_accepts_legacy_proof_summary(run: Path) -> None:
    path = run / "reports" / "report-pack.json"
    pack = _load(path)
    assert pack["findings"]
    pack["proof_table"] = [{"finding_id": row["id"], "evidence_count": 1} for row in pack["findings"]]
    _dump(path, pack)

    report = build_validation_report(run_dir=run, read_only=True)
    assert report["valid"] is True, report["issues"]


def test_wrapped_findings_have_the_same_validation_as_the_list(run: Path) -> None:
    path = run / "findings" / "findings.json"
    rows = _load(path)
    rows[0]["framework_mappings"] = {"cis_m365_v3": 7}
    rows.append(7)
    _dump(path, rows)
    unwrapped = build_validation_report(run_dir=run, read_only=True)
    _dump(path, {"findings": rows})
    wrapped = build_validation_report(run_dir=run, read_only=True)

    assert wrapped == unwrapped
    assert wrapped["valid"] is False
    assert any(issue["code"] == "invalid_framework_mapping_value" and issue["severity"] == "error"
               for issue in wrapped["issues"])
    assert {"code": "invalid_finding_row", "severity": "error", "path": "findings/findings.json",
            "details": {"row_index": len(rows) - 1}} in wrapped["issues"]


@pytest.mark.parametrize("rows", [[], {"findings": []}, None])
def test_empty_or_absent_finding_register_is_valid(run: Path, rows: Any) -> None:
    relative = "findings/findings.json"
    path = run / relative
    if rows is None:
        manifest_path = run / "run-manifest.json"
        manifest = _load(manifest_path)
        assert manifest.pop("findings_path") == relative
        _dump(manifest_path, manifest)
        path.unlink()
    else:
        _dump(path, rows)

    report = build_validation_report(run_dir=run, read_only=True)
    assert report["valid"] is True, report["issues"]


# ---- tenant_identity.py reconcile_tenant_identity: a recorded identity status that is not a string ---------------


@pytest.mark.parametrize("status", [["verified"], {"verified": True}])
def test_recorded_identity_status_that_is_not_text_is_a_conflict(run: Path, status: Any) -> None:
    path = run / "run-manifest.json"
    manifest = _load(path)
    manifest["tenant_identity"] = {**manifest["tenant_identity"], "status": status}
    _dump(path, manifest)

    assert RunBundle(run).metadata()["tenant_identity"]["status"] == "conflict"
    assert "tenant_identity_conflict" in _codes(run)


# ---- evidence_db.py load_run_index_summary: a schema whose error text is not UTF-8 -------------------------------
# A corrupted table name makes SQLite report "malformed database schema (s\xe5ction_stats)"; CPython raises
# UnicodeDecodeError decoding that message instead of sqlite3.DatabaseError.


def test_index_with_a_schema_error_that_is_not_utf8_reads_as_untrusted(run: Path) -> None:
    index = run / "index" / "evidence.sqlite"
    data = index.read_bytes()
    first = data.index(b"section_stats")
    index.write_bytes(data[:first] + b"s\xe5ction_stats" + data[first + len(b"section_stats"):])

    assert load_run_index_summary(run) == {}
    assert RunBundle(run).metadata()["run_id"]  # falls back to the manifest


def test_validation_reports_an_index_whose_schema_error_is_not_utf8_as_invalid(run: Path) -> None:
    index = run / "index" / "evidence.sqlite"
    data = index.read_bytes()
    first = data.index(b"section_stats")
    index.write_bytes(data[:first] + b"s\xe5ction_stats" + data[first + len(b"section_stats"):])

    assert "invalid_evidence_sqlite" in _codes(run)


# ---- contracts.py _validate_manifest_artifact_paths, run_bundle.py _present: a name over NAME_MAX ---------------
# (CPython 3.11 to 3.13 raise ENAMETOOLONG from Path.exists; 3.14 and later read it as absent)

LONG_NAME = "A" * 300


def test_manifest_artifact_path_over_name_max_is_refused_not_raised(run: Path) -> None:
    from azure_tenant_audit.run_files import UnsafeRunFileError

    path = run / "run-manifest.json"
    manifest = _load(path)
    manifest["data_handling_path"] = LONG_NAME
    _dump(path, manifest)

    with pytest.raises(UnsafeRunFileError):  # the run-file reader's refusal, never OSError from the existence probe
        build_validation_report(run_dir=run, read_only=True)


def test_bundle_reader_refuses_a_manifest_path_over_name_max(run: Path) -> None:
    from azure_tenant_audit.run_files import UnsafeRunFileError

    path = run / "run-manifest.json"
    manifest = _load(path)
    manifest["action_plan_path"] = LONG_NAME
    _dump(path, manifest)

    with pytest.raises(UnsafeRunFileError):
        RunBundle(run).action_plan()


# ---- M18-T03e (Isambard campaign seg0) ---------------------------------------------------------------------------
# evidence_db.py load_run_index_summary: a section_stats row whose item_count is not an integer. The schema says
# INTEGER NOT NULL, so such a row can only come from a tampered index; the index reads as untrusted.


def _replace_section_stats(run: Path, rows: list[tuple[str, Any, str]]) -> None:
    import sqlite3

    conn = sqlite3.connect(run / "index" / "evidence.sqlite")
    try:
        conn.execute("DROP TABLE section_stats")
        conn.execute("CREATE TABLE section_stats (section_name TEXT PRIMARY KEY, item_count, source_path TEXT)")
        conn.executemany("INSERT INTO section_stats VALUES (?, ?, ?)", rows)
        conn.commit()
    finally:
        conn.close()


@pytest.mark.parametrize("count", [None, "many", 1.5e308 * 10])
def test_index_section_count_that_is_not_an_integer_reads_as_untrusted(run: Path, count: Any) -> None:
    _replace_section_stats(run, [("users", 3, "raw/users.json"), ("groups", count, "raw/groups.json")])

    assert load_run_index_summary(run) == {}
    metadata = RunBundle(run).metadata()
    assert metadata["run_id"]  # falls back to the manifest
    assert isinstance(metadata["item_count"], int)


# run_bundle.py _summary_section_stats: a summary.json collector row whose item_count is not a number.


@pytest.mark.parametrize("count", [[1], {"n": 1}, "many", float("inf")])
def test_summary_collector_count_that_is_not_a_number_reads_as_zero(run: Path, count: Any) -> None:
    path = run / "summary.json"
    summary = _load(path)
    assert summary["collectors"], "the sample summary lists collectors"
    summary["collectors"][0]["item_count"] = count
    _dump(path, summary)
    _replace_section_stats(run, [])  # the summary is the only section source left

    bundle = RunBundle(run)
    name = summary["collectors"][0]["name"]
    assert name in bundle.collector_coverage()
    metadata = bundle.metadata()
    row = next(row for row in metadata["section_stats"] if row["name"] == name)
    assert row["item_count"] == 0
    assert isinstance(metadata["item_count"], int)


# ---- M18-T03f (hostman campaign 2): contracts.py _validate_api_inventory, outside-declared call lists that are not lists


@pytest.mark.parametrize("calls", [True, 7, 2.5])
def test_outside_declared_call_lists_that_are_not_lists_are_a_warning_with_no_calls(run: Path, calls: Any) -> None:
    path = _manifest_file(run, "api_inventory_path")
    inventory = _load(path)
    inventory["observed_ledger"] = {"outside_declared": {"count": 2, "graph": calls, "commands": calls,
                                                         "teams_admin_rest": calls, "sharepoint_admin_rest": calls}}
    _dump(path, inventory)

    report = build_validation_report(run_dir=run, read_only=True)
    warnings = [issue for issue in report["issues"] if issue["code"] == "observed_call_outside_declared"]
    assert len(warnings) == 1
    assert warnings[0]["details"] == {"count": 2, "graph": [], "commands": [], "teams_admin_rest": [],
                                      "sharepoint_admin_rest": []}
