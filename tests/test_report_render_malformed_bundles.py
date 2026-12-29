"""M18-T03d: a tampered run bundle from the hostman report_render fuzz campaign renders strict JSON or is refused.

Each case is the minimised shape behind one report_render crash, planted in a fresh offline replay of a shipped sample.
"""

from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from auditex import cli as product_cli
from auditex import run_bundle
from auditex.reporting import preview_report
from azure_tenant_audit.cli import run_offline

REPO = Path(__file__).resolve().parents[1]
M365_SAMPLE = REPO / "examples" / "sample_audit_bundle" / "sample_result.json"
GOOGLE_SAMPLE = REPO / "examples" / "google_workspace_sample.json"


@pytest.fixture(scope="module")
def templates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    out = tmp_path_factory.mktemp("templates")
    assert run_offline(M365_SAMPLE, out, "contoso", "m") == 0
    code = product_cli.main(["google", "run", "--offline", "--sample", str(GOOGLE_SAMPLE), "--tenant-name", "g",
                             "--run-name", "g", "--out", str(out)])
    assert code in (0, 1)
    return {"m365": out / "contoso-m", "gws": out / "g-g"}


def _copy(templates: dict[str, Path], which: str, tmp_path: Path) -> Path:
    run = tmp_path / which
    shutil.copytree(templates[which], run, symlinks=True)
    return run


def _strict(content: str) -> Any:
    def refuse(value: str) -> None:
        raise AssertionError(f"bare constant {value} in JSON output")

    return json.loads(content, parse_constant=refuse)


def _edit(path: Path, change: Any) -> None:
    value = json.loads(path.read_text(encoding="utf-8"))
    change(value)
    path.write_text(json.dumps(value), encoding="utf-8")  # allow_nan: writes Infinity and NaN as the fuzzer did


@pytest.mark.parametrize("profile", ["local", "shareable"])
def test_preview_reuses_the_manifest_and_pack_reads(templates, monkeypatch, profile: str) -> None:
    reads: Counter[str] = Counter()
    read_json = run_bundle._read_json

    def record(root: Path, path: Path, fallback: Any, *, field: str) -> Any:
        reads[path.name] += 1
        return read_json(root, path, fallback, field=field)

    monkeypatch.setattr(run_bundle, "_read_json", record)
    result = preview_report(run_dir=str(templates["m365"]), format_name="json", profile=profile,
                            include_sections=["summary"])
    assert result["sections"] == ["summary"]
    assert reads["run-manifest.json"] == reads["report-pack.json"] == 1


# ---- reporting.py render_oscal: evidence refs that are not a list ------------------------------------------------


@pytest.mark.parametrize("refs", [7, 2.5, True])
def test_oscal_renders_a_finding_whose_evidence_refs_are_not_a_list(templates, tmp_path: Path, refs: Any) -> None:
    run = _copy(templates, "m365", tmp_path)

    def plant(findings: Any) -> None:
        rows = findings["findings"] if isinstance(findings, dict) else findings
        rows[0]["evidence_refs"] = refs

    _edit(run / "findings" / "findings.json", plant)
    _edit(run / "reports" / "report-pack.json", plant)

    content = preview_report(run_dir=str(run), format_name="oscal", profile="shareable")["content"]
    assert _strict(content)


# ---- reporting.py _json: a number in the bundle that is Infinity or NaN ------------------------------------------


@pytest.mark.parametrize("profile", ["shareable", "customer_pack"])
@pytest.mark.parametrize("number", [float("inf"), float("-inf"), float("nan")])
def test_json_report_writes_a_non_finite_bundle_number_as_null(templates, tmp_path: Path, profile: str, number: float) -> None:
    run = _copy(templates, "gws", tmp_path)

    def plant(pack: dict[str, Any]) -> None:
        signals = {signal["id"]: signal for signal in pack["breach_sweep"]["signals"]}
        signals["gws.dwd_client"]["finding_count"] = number
        signals["gws.oauth_scope"]["finding_count"] = 0

    _edit(run / "reports" / "report-pack.json", plant)

    content = preview_report(run_dir=str(run), format_name="json", profile=profile)["content"]
    assert "Infinity" not in content and "NaN" not in content
    signals = {signal["id"]: signal for signal in _strict(content)["sections"]["breach_sweep"]["signals"]}
    assert signals["gws.dwd_client"]["finding_count"] is None
    assert signals["gws.oauth_scope"]["finding_count"] == 0


# ---- reporting.py preview_report: a legacy Google tenant id that is a JSON literal -------------------------------


@pytest.mark.parametrize("tenant_id", ["null", "true", "false", "0", "clear"])
def test_legacy_tenant_id_that_is_no_customer_id_leaves_json_output_intact(templates, tmp_path: Path, tenant_id: str) -> None:
    run = _copy(templates, "gws", tmp_path)

    def plant(manifest: dict[str, Any]) -> None:
        manifest["tenant_id"] = tenant_id

    _edit(run / "run-manifest.json", plant)

    for profile in ("local", "customer_pack"):
        content = preview_report(run_dir=str(run), format_name="json", profile=profile)["content"]
        assert "<customer-id>" not in content
        _strict(content)


# ---- M18-T03f (hostman campaign 2): breach/report.py render_markdown_lines, a breach sweep whose signals are a number


@pytest.mark.parametrize("signals", [7, 2.5, True])
def test_markdown_renders_a_breach_sweep_whose_signals_are_not_a_list(templates, tmp_path: Path, signals: Any) -> None:
    run = _copy(templates, "m365", tmp_path)

    def plant(pack: Any) -> None:
        pack["breach_sweep"] = {"window_days": 30, "counts": {"found": 1}, "signals": signals}

    _edit(run / "reports" / "report-pack.json", plant)

    content = preview_report(run_dir=str(run), format_name="md", include_sections=["breach_sweep"],
                             profile="shareable")["content"]
    assert "## Breach sweep" not in content
