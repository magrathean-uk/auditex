"""C3: validation.json error coverage.

Currently ``contracts.build_validation_report`` catches missing
artifacts, broken evidence_refs, malformed normalized records, and
unsafe ``ai_safe/`` drift. C3 adds three more failure modes that have
historically slipped through:

(a) ``duplicate_record_key`` — two records in the same normalised
    section resolve to the same key (collides in evidence DB).
(b) ``unknown_finding_collector`` — a finding's ``collector`` field
    points at something that isn't in REGISTRY (typo, removed
    collector, hand-edited bundle).
(c) ``unknown_framework_mapping_key`` /
    ``invalid_framework_mapping_value`` — a finding's
    ``framework_mappings`` references a framework key outside the
    canonical set, or a value isn't a non-empty list of strings.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

# Re-use the bundle prep from C1.
from test_finalize_idempotent import _prepare_bundle_for_finalize

from azure_tenant_audit.contracts import build_validation_report
from azure_tenant_audit.finalize import finalize_bundle_contract


def _bundle(tmp_path: Path) -> Path:
    writer, kwargs = _prepare_bundle_for_finalize(tmp_path)
    finalize_bundle_contract(**kwargs)
    return writer.run_dir


def _issue_codes(report: dict) -> list[str]:
    return [issue["code"] for issue in report.get("issues", [])]


# ----- (a) duplicate_record_key -----


def test_validation_flags_duplicate_record_keys_within_section(tmp_path: Path) -> None:
    run_dir = _bundle(tmp_path)

    target = None
    for path in sorted((run_dir / "normalized").glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        records = payload.get("records") or []
        if isinstance(records, list) and records and isinstance(records[0], dict):
            target = (path, payload)
            break
    assert target is not None, "normalized fixture must yield at least one section with records"

    path, payload = target
    duplicated = dict(payload["records"][0])
    payload["records"].append(duplicated)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    report = build_validation_report(run_dir=run_dir)
    assert "duplicate_record_key" in _issue_codes(report), report["issues"]
    assert report["valid"] is False


# ----- (b) unknown_finding_collector -----


def _ensure_finding(run_dir: Path, mutator) -> None:  # noqa: ANN001
    findings_path = run_dir / "findings" / "findings.json"
    if not findings_path.exists():
        findings_path.parent.mkdir(parents=True, exist_ok=True)
        findings_path.write_text("[]", encoding="utf-8")
    findings = json.loads(findings_path.read_text(encoding="utf-8"))
    if not findings:
        findings = [
            {
                "id": "synthetic:1",
                "rule_id": "synthetic.rule",
                "severity": "medium",
                "title": "synthetic",
                "status": "open",
                "collector": "identity",
                "evidence_refs": [
                    {
                        "artifact_path": "summary.json",
                        "artifact_kind": "summary",
                        "collector": "identity",
                        "record_key": "k",
                    }
                ],
                "framework_mappings": {"cis_m365_v3": ["1.1"]},
            }
        ]
    mutator(findings[0])
    findings_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")


def test_validation_flags_finding_with_unknown_collector(tmp_path: Path) -> None:
    run_dir = _bundle(tmp_path)
    _ensure_finding(run_dir, lambda f: f.update({"collector": "no_such_collector_xyz"}))
    report = build_validation_report(run_dir=run_dir)
    _assert_invalid(report, "unknown_finding_collector")


# ----- (c) framework_mappings -----


_MAPPING_CODES = {"unknown_framework_mapping_key", "invalid_framework_mapping_value"}


def _assert_invalid(report: dict, code: str) -> None:
    assert report["valid"] is False, report["issues"]
    assert any(issue["code"] == code and issue["severity"] == "error" for issue in report["issues"]), report["issues"]


def test_validation_flags_unknown_framework_key(tmp_path: Path) -> None:
    run_dir = _bundle(tmp_path)
    _ensure_finding(
        run_dir,
        lambda f: f.setdefault("framework_mappings", {}).update(
            {"made_up_framework_2099": ["XYZ-1"]}
        ),
    )
    report = build_validation_report(run_dir=run_dir)
    _assert_invalid(report, "unknown_framework_mapping_key")


def test_validation_flags_empty_control_id_in_mapping(tmp_path: Path) -> None:
    run_dir = _bundle(tmp_path)
    _ensure_finding(
        run_dir,
        lambda f: f.update({"framework_mappings": {"cis_m365_v3": ["", "  "]}}),
    )
    report = build_validation_report(run_dir=run_dir)
    _assert_invalid(report, "invalid_framework_mapping_value")


def test_validation_flags_non_list_framework_value(tmp_path: Path) -> None:
    run_dir = _bundle(tmp_path)
    _ensure_finding(
        run_dir,
        lambda f: f.update({"framework_mappings": {"cis_m365_v3": "not-a-list"}}),
    )
    report = build_validation_report(run_dir=run_dir)
    _assert_invalid(report, "invalid_framework_mapping_value")


@pytest.mark.parametrize("framework, control", [("google_workspace_baseline", "identity.2sv"), ("cis_m365_v3", "1.1")])
def test_validation_accepts_supported_framework_mapping(tmp_path: Path, framework: str, control: str) -> None:
    run_dir = _bundle(tmp_path)
    _ensure_finding(
        run_dir,
        lambda f: f.update({"framework_mappings": {framework: [control]}}),
    )

    report = build_validation_report(run_dir=run_dir)

    assert not _MAPPING_CODES.intersection(_issue_codes(report)), report["issues"]


def test_clean_bundle_validation_remains_valid(tmp_path: Path) -> None:
    """C3 additions must not regress the clean-bundle case."""
    run_dir = _bundle(tmp_path)
    report = build_validation_report(run_dir=run_dir)
    codes = _issue_codes(report)
    assert "duplicate_record_key" not in codes
    assert "unknown_finding_collector" not in codes
    assert not _MAPPING_CODES.intersection(codes)
    assert report["valid"] is True, report["issues"]


def test_normalized_sections_are_parsed_once_in_original_issue_order(tmp_path: Path, monkeypatch) -> None:
    from azure_tenant_audit import contracts

    directory = tmp_path / "normalized"
    directory.mkdir()
    reads = []
    read_json = contracts._read_json

    def count_read(path, *args, **kwargs):
        reads.append(path.name)
        return read_json(path, *args, **kwargs)

    monkeypatch.setattr(contracts, "_read_json", count_read)
    malformed = []
    duplicates = []
    for index in range(8):
        name = f"section-{index}.json"
        path = directory / name
        path.write_text(json.dumps({"records": [{"id": "same"}, 7, {"id": "same"}]}), encoding="utf-8")
        malformed.append({"code": "bad_record_keys", "severity": "error", "path": f"normalized/{name}", "details": [1]})
        duplicates.append({"code": "duplicate_record_key", "severity": "error", "path": f"normalized/{name}",
                           "details": [{"record_key": f"section-{index}:same", "first": 0, "second": 2}]})

    issues: list[dict] = []
    contracts._validate_normalized_records(tmp_path, issues)

    assert reads == [f"section-{index}.json" for index in range(8)]
    assert issues == malformed + duplicates
    unique_issues: list[dict] = []
    contracts._validate_record_key_uniqueness(tmp_path, unique_issues)
    assert unique_issues == duplicates


# ----- (d) an evidence file that was cut short -----


def _evidence_files(run_dir: Path) -> dict[str, Path]:
    _ensure_finding(run_dir, lambda finding: None)
    manifest_path = run_dir / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.update(findings_path="findings/findings.json", coverage_path="coverage.json")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (run_dir / "coverage.json").write_text("[{}]", encoding="utf-8")
    (run_dir / "ai_safe").mkdir(exist_ok=True)
    (run_dir / "ai_safe" / "extra.json").write_text('{"kind": "extra"}', encoding="utf-8")
    (run_dir / "normalized" / "extra.json").write_text('{"kind": "extra", "records": []}', encoding="utf-8")
    return {name: run_dir / name for name in
            ("findings/findings.json", "coverage.json", "ai_safe/extra.json", "normalized/extra.json")}


@pytest.mark.parametrize("content", ["cut short", "nested too deeply"])
@pytest.mark.parametrize("name", ["findings/findings.json", "coverage.json", "ai_safe/extra.json", "normalized/extra.json"])
def test_validation_flags_an_evidence_file_that_is_not_json(tmp_path: Path, name: str, content: str) -> None:
    run_dir = _bundle(tmp_path)
    path = _evidence_files(run_dir)[name]
    before = build_validation_report(run_dir=run_dir)["issues"]
    path.write_text(path.read_text(encoding="utf-8")[:-1] if content == "cut short" else "[" * 100_000, encoding="utf-8")

    report = build_validation_report(run_dir=run_dir)

    issue = {"code": "invalid_json_artifact", "severity": "error", "path": name}
    assert issue in report["issues"] and issue not in before
    assert report["valid"] is False


@pytest.mark.parametrize(("name", "field"), [("findings/findings.json", "findings_path"), ("coverage.json", "coverage_path")])
def test_validation_flags_a_declared_evidence_file_that_is_missing(tmp_path: Path, name: str, field: str) -> None:
    run_dir = _bundle(tmp_path)
    _evidence_files(run_dir)[name].unlink()

    issues = build_validation_report(run_dir=run_dir)["issues"]

    assert {"code": "missing_manifest_artifact", "severity": "error", "path": name, "details": field} in issues
