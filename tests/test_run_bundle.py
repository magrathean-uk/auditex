from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from support import RunBundleBuilder

from auditex import run_bundle
from auditex.run_bundle import RunBundle


def test_run_bundle_view_uses_contract_report_pack_then_artifact_fallbacks(tmp_path: Path) -> None:
    run_dir = (
        RunBundleBuilder(tmp_path)
        .manifest(report_pack_path="custom/report-pack.json")
        .summary(tenant_name="legacy", assurance={"score": 75, "grade": "usable"})
        .report_pack(
            path="custom/report-pack.json",
            summary={"tenant_name": "acme", "overall_status": "partial", "finding_count": 1, "open_count": 1},
            findings=[{"id": "f1", "status": "open", "title": "Fix"}],
            action_plan=[{"id": "f1", "title": "Fix"}],
        )
        .blockers([{"collector": "identity"}])
        .evidence_db(path="custom/evidence.sqlite")
        .build()
    )

    bundle = RunBundle(run_dir)

    assert bundle.report_summary()["tenant_name"] == "acme"
    assert bundle.report_summary()["assurance"] == {"score": 75, "grade": "usable"}
    assert bundle.finding_rows() == [{"id": "f1", "status": "open", "title": "Fix"}]
    assert bundle.action_plan_rows() == [{"id": "f1", "title": "Fix"}]
    assert bundle.blocker_rows() == [{"collector": "identity"}]
    assert bundle.evidence_db_path() == run_dir / "custom" / "evidence.sqlite"
    assert bundle.metadata()["run_id"] == "run-1"


def test_run_bundle_view_keeps_legacy_shape_and_read_contract(tmp_path: Path) -> None:
    run_dir = (
        RunBundleBuilder(tmp_path)
        .manifest(tenant_name="legacy", run_id="run-old", overall_status="ok", findings_count=2)
        .summary(tenant_name="legacy", overall_status="ok")
        .findings({"findings": [{"id": "f1", "status": "open"}, {"id": "f2", "status": "accepted_risk"}]})
        .action_plan({"open_findings": [{"id": "f1", "title": "Fix"}], "waived_findings": [], "blocked": []})
        .build()
    )

    bundle = RunBundle(run_dir)
    payload = bundle.read()

    assert bundle.report_summary()["overall_status"] == "ok"
    assert bundle.finding_rows()[0]["id"] == "f1"
    assert bundle.action_plan_rows() == [{"id": "f1", "title": "Fix"}]
    assert payload["manifest"]["tenant_name"] == "legacy"
    assert payload["findings"]["findings"][1]["status"] == "accepted_risk"
    assert payload["action_plan"]["open_findings"][0]["id"] == "f1"


def test_a_bundle_parses_its_large_files_once_and_again_after_a_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = (
        RunBundleBuilder(tmp_path)
        .summary(tenant_name="acme")
        .report_pack(summary={"tenant_name": "acme"}, findings=[{"id": "f1", "status": "open"}])
        .findings([{"id": "f1", "status": "open"}])
        .build()
    )
    reads: Counter[str] = Counter()
    read_json = run_bundle._read_json

    def counted(root: Path, path: Path, fallback: Any, **kwargs: Any) -> Any:
        reads[path.name] += 1
        return read_json(root, path, fallback, **kwargs)

    monkeypatch.setattr(run_bundle, "_read_json", counted)
    bundle = RunBundle(run_dir)
    bundle.read()
    assert bundle.unreadable_finding_source() is None and bundle.finding_rows() == [{"id": "f1", "status": "open"}]
    assert {reads[name] for name in ("run-manifest.json", "summary.json", "report-pack.json", "findings.json")} == {1}

    # What a caller adds to its copy stays with it.
    bundle.manifest()["added"] = True
    bundle.report_pack()[1]["added"] = True
    assert "added" not in bundle.manifest() and "added" not in bundle.report_pack()[1]

    (run_dir / "reports" / "report-pack.json").write_text('{"findings": [{"id": "f2"}]}', encoding="utf-8")
    assert bundle.finding_rows() == [{"id": "f2"}]


def test_a_file_nested_too_deeply_reads_as_unreadable(tmp_path: Path) -> None:
    run_dir = RunBundleBuilder(tmp_path).report_pack(summary={}, findings=[]).build()
    (run_dir / "reports" / "report-pack.json").write_text("[" * 100_000, encoding="utf-8")
    (run_dir / "bundle-hashes.json").write_text("[" * 100_000, encoding="utf-8")

    bundle = RunBundle(run_dir)

    assert bundle.finding_source_state() == "unreadable"
    assert bundle.integrity()["status"] == "invalid"
