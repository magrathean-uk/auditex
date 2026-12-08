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


# ---- contracts.py _validate_report_pack: findings that are not a list beside a proof table -----------------------


@pytest.mark.parametrize("findings", [7, 2.5, True])
def test_report_pack_findings_that_are_not_a_list_are_invalid(run: Path, findings: Any) -> None:
    path = run / "reports" / "report-pack.json"
    pack = _load(path)
    assert isinstance(pack.get("proof_table"), list)
    pack["findings"] = findings
    _dump(path, pack)

    assert "invalid_report_pack_findings" in _codes(run)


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
