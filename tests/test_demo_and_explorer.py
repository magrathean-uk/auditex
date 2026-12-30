from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest

from auditex.cli import main as auditex_main
from auditex.demo import FALLBACK_SAMPLE, DemoOptions, run_demo
from auditex.explorer import build_explorer_data, render_explorer_html, write_explorer
from auditex.reporting import (
    verify_enterprise_handoff_pack,
    write_enterprise_handoff_pack,
)
from azure_tenant_audit.cli import run_offline

REPO_ROOT = Path(__file__).resolve().parents[1]
KNOWN_BAD = REPO_ROOT / "examples" / "sample_audit_bundle" / "known_bad_result.json"


def _known_bad_run(tmp_path: Path) -> Path:
    assert run_offline(KNOWN_BAD, tmp_path, "demo", "kb") == 0
    return tmp_path / "demo-kb"


def test_demo_walkthrough_runs_offline_end_to_end(tmp_path: Path) -> None:
    stream = io.StringIO()
    out_dir = tmp_path / "demo"

    rc = run_demo(DemoOptions(out_dir=out_dir, sample=REPO_ROOT / FALLBACK_SAMPLE, pause=False, stream=stream))

    output = stream.getvalue()
    assert rc == 0, output
    assert "No Microsoft 365 tenant is contacted" in output
    for heading in ("Plan read-only access", "Collect evidence", "Read the risk summary", "Open one finding", "attack path", "checksum-verified"):
        assert heading in output
    assert "(0 with write access)" in output
    flat = " ".join(output.split())
    for api in ("Office 365 Exchange Online", "Microsoft Exchange Online Protection"):
        assert f"Exchange.ManageAsApp on {api} (write-capable, used only for reading)" in flat
    assert "Edit one line of handoff.md, verify again: INVALID (checksum_mismatch)" in output
    assert "Restore the file, verify again: valid" in output
    assert (out_dir / "explorer.html").is_file()
    assert "\033[" not in output, "colour codes must not be written to a non-terminal stream"


def test_explorer_is_self_contained_and_embeds_evidence(tmp_path: Path) -> None:
    run_dir = _known_bad_run(tmp_path)

    data = build_explorer_data(run_dir)
    page = render_explorer_html(data)

    assert data["contract_valid"] is True
    assert len(data["findings"]) == 13
    assert data["evidence"], "evidence records referenced by findings are embedded"
    assert data["data_handling"]["write_actions"] is False
    assert not re.search(r"""(src|href)=["']https?://""", page), "the explorer must not load remote resources"
    assert "fetch(" not in page and "XMLHttpRequest" not in page
    embedded = page.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0]
    assert json.loads(embedded)["runs"][0]["tenant"] == "demo"


def test_report_explorer_command_writes_default_path(tmp_path: Path, capsys) -> None:
    run_dir = _known_bad_run(tmp_path)

    rc = auditex_main(["report", "explorer", str(run_dir)])

    assert rc == 0
    assert (run_dir / "reports" / "explorer.html").is_file()
    assert capsys.readouterr().out.strip().endswith("explorer.html")


def test_write_explorer_creates_parent_folders(tmp_path: Path) -> None:
    run_dir = _known_bad_run(tmp_path)

    path = write_explorer(run_dir, tmp_path / "nested" / "page.html")

    assert path.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_verify_pack_reports_each_tampered_file_once_with_relative_path(tmp_path: Path) -> None:
    run_dir = _known_bad_run(tmp_path)
    pack_dir = tmp_path / "pack"
    write_enterprise_handoff_pack(str(run_dir), str(pack_dir))
    (pack_dir / "handoff.md").write_text("edited\n", encoding="utf-8")

    result = verify_enterprise_handoff_pack(str(pack_dir))

    mismatches = [issue for issue in result["issues"] if issue["code"] == "checksum_mismatch"]
    assert len(mismatches) == 1
    assert mismatches[0]["path"] == "handoff.md"
    assert len(mismatches[0]["sources"]) == 2
    assert str(tmp_path) not in json.dumps(result["issues"])


def _load_generator():
    import importlib.util

    spec = importlib.util.spec_from_file_location("make_remediated_demo", REPO_ROOT / "scripts" / "make-remediated-demo.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_remediated_demo_twin_matches_its_generator() -> None:
    generator = _load_generator()
    source = json.loads(generator.SOURCE.read_text(encoding="utf-8"))
    expected, changes = generator.remediate(source)

    assert changes, "the twin applies at least one remediation"
    assert json.loads(generator.TARGET.read_text(encoding="utf-8")) == expected, "run python3 scripts/make-remediated-demo.py"


def test_remediated_twin_only_resolves_findings_and_drops_critical_grade(tmp_path: Path) -> None:
    demo_dir = REPO_ROOT / "examples" / "demo_tenant"
    assert run_offline(demo_dir / "demo_tenant.json", tmp_path, "halcyon", "before") == 0
    assert run_offline(demo_dir / "demo_tenant_remediated.json", tmp_path, "halcyon", "after") == 0

    def load(run: str, relative: str):
        return json.loads((tmp_path / f"halcyon-{run}" / relative).read_text(encoding="utf-8"))

    before_ids = {item["id"] for item in load("before", "findings/findings.json")}
    after_ids = {item["id"] for item in load("after", "findings/findings.json")}
    before_risk = load("before", "reports/report-pack.json")["summary"]["risk"]
    after_risk = load("after", "reports/report-pack.json")["summary"]["risk"]

    assert after_ids < before_ids, "remediation resolves findings without introducing new ones"
    assert load("after", "validation.json")["valid"] is True
    assert before_risk["grade"] == "critical" and after_risk["grade"] != "critical"
    assert after_risk["score"] < before_risk["score"]


def test_demo_includes_before_after_step_for_demo_tenant(tmp_path: Path) -> None:
    stream = io.StringIO()

    rc = run_demo(DemoOptions(out_dir=tmp_path / "demo", pause=False, html=False, stream=stream))

    output = stream.getvalue()
    assert rc == 0, output
    assert "Fix the worst issues, re-audit" in output
    assert "new 0" in output
    assert "Halcyon Freight Ltd" in output


def test_demo_remediation_displays_the_same_new_counts_as_compare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from auditex import demo
    from auditex.compare import build_finding_delta

    sample_path = tmp_path / demo.DEMO_SAMPLE.name
    sample_path.with_name(demo.REMEDIATED_SAMPLE.name).write_text("{}", encoding="utf-8")
    reports = {"risk": {"grade": "high", "score": 17}}
    current = [{"id": f"finding:{key}", "rule_id": f"rule.{key}", "severity": "high"} for key in ("known", "new-rule")]
    before = tmp_path / "runs" / f"{demo.DEMO_TENANT_NAME}-{demo.DEMO_RUN_NAME}"
    after = tmp_path / "runs" / f"{demo.DEMO_TENANT_NAME}-after-fixes"
    for run, findings, rules in ((before, [], ["rule.known"]), (after, current, ["rule.known", "rule.new-rule"])):
        (run / "reports").mkdir(parents=True)
        (run / "findings").mkdir()
        (run / "run-manifest.json").write_text(json.dumps({"rule_ids": rules}), encoding="utf-8")
        (run / "reports" / "report-pack.json").write_text(json.dumps({"summary": reports, "findings": findings}), encoding="utf-8")
        (run / "findings" / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    delta = build_finding_delta({"path": str(before)}, {"path": str(after)})
    assert [row["id"] for row in delta["new"]] == ["finding:known"]
    assert [row["id"] for row in delta["newly_assessed"]] == ["finding:new-rule"]
    monkeypatch.setattr(demo, "run_offline", lambda *args, **kwargs: 0)
    stream = io.StringIO()

    assert demo._step_remediation(_console(160, stream, pause=False), sample_path, tmp_path, [], {"summary": reports}, None)

    assert f"new {len(delta['new'])} newly assessed {len(delta['newly_assessed'])}" in " ".join(stream.getvalue().split())


def test_demo_never_loads_sensitive_users_from_environment(tmp_path: Path, monkeypatch, capsys) -> None:
    from azure_tenant_audit import sensitive_users

    canary = "demo-operator-canary@example.invalid"
    source = tmp_path / "operator.txt"
    source.write_text(canary)
    monkeypatch.setenv("AUDITEX_SENSITIVE_USERS_FILE", str(source))

    def forbidden(*args, **kwargs):
        raise AssertionError("demo must not resolve operator inputs")

    monkeypatch.setattr(sensitive_users, "load_sensitive_users", forbidden)
    out_dir = tmp_path / "demo"
    assert auditex_main(["demo", "--no-pause", "--no-html", "--out", str(out_dir)]) == 0
    manifests = list((out_dir / "runs").glob("*/run-manifest.json"))
    assert len(manifests) == 2
    for path in manifests:
        assert json.loads(path.read_text())["operator_inputs"]["sensitive_users"] == {"supplied": False}
        assert not (path.parent / "operator-inputs/sensitive-users.txt").exists()
    for path in out_dir.rglob("*"):
        if path.is_file():
            assert canary.encode() not in path.read_bytes()
    assert canary not in capsys.readouterr().out


def test_demo_shows_detection_baselines_and_graph_attack_path(tmp_path: Path) -> None:
    stream = io.StringIO()

    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", pause=False, html=True, stream=stream)) == 0

    output = stream.getvalue()
    assert "Would anyone notice?" in output
    assert "CIS M365 v7" in output and "fail" in output
    assert "Break it: remove tom.fielding@halcyonfreight.example as owner of Payroll Export" in " ".join(output.split())
    page = (tmp_path / "demo" / "explorer.html").read_text(encoding="utf-8")
    assert 'data-view="detection"' in page and 'data-view="baselines"' in page


def test_demo_runs_from_a_non_repo_cwd_with_relative_out(tmp_path: Path, monkeypatch, capsys) -> None:
    # R077: the default --out is relative; it must land under the cwd, not be read back from the package tree.
    work = tmp_path / "elsewhere"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.delenv("AUDITEX_RESOURCE_ROOT", raising=False)

    rc = auditex_main(["demo", "--no-pause", "--no-html"])

    assert rc == 0, capsys.readouterr().out
    assert (work / "outputs" / "demo" / "runs").is_dir()
    assert "Read the risk summary" in capsys.readouterr().out


def test_demo_reads_a_relative_sample_from_the_cwd(tmp_path: Path, monkeypatch, capsys) -> None:
    work = tmp_path / "elsewhere"
    work.mkdir()
    (work / "mine.json").write_bytes(KNOWN_BAD.read_bytes())
    monkeypatch.chdir(work)

    rc = auditex_main(["demo", "--no-pause", "--no-html", "--sample", "mine.json", "--out", "d"])

    assert rc == 0, capsys.readouterr().out
    assert (work / "d" / "runs").is_dir()


def test_demo_rerun_into_a_used_folder_says_how_to_proceed(tmp_path: Path, capsys) -> None:
    # R143: the demo folder is not recreated; a second run is refused and must say why and what to do.
    out = tmp_path / "d"
    assert auditex_main(["demo", "--no-pause", "--no-html", "--sample", str(KNOWN_BAD), "--out", str(out)]) == 0
    capsys.readouterr()

    rc = auditex_main(["demo", "--no-pause", "--no-html", "--sample", str(KNOWN_BAD), "--out", str(out)])

    captured = capsys.readouterr()
    assert rc == 2
    assert "is not empty" in captured.err and "--out" in captured.err


# W18 accessible report and print view. Measured in headless Chrome on synthetic demo runs (390 px, 1440 px,
# 200% zoom, print); these pin the fixes that measurement needed.
ASSETS = REPO_ROOT / "src" / "auditex"


# #228: the transcript fits the terminal and reports the states the run actually returned.

class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def _console(width: int, stream: io.StringIO | None = None, **kwargs):  # noqa: ANN003, ANN202
    from auditex.demo import _Console

    return _Console(DemoOptions(stream=stream or io.StringIO(), width=width, **kwargs))


def _fits(text: str, width: int) -> list[str]:
    """Lines wider than the terminal, other than a line that holds one whole unbreakable name (path, identifier)."""
    return [line for line in text.splitlines()
            if len(line) > width and not any(len(word) >= width - 12 for word in line.split())]


def _thousand_findings() -> tuple[dict, list[dict]]:
    long_id = "identity-and-access-governance-conditional-access-policy-exclusions-" + "x" * 40
    findings = [
        {"id": f"f{index}", "severity": ("critical", "high", "medium", "low")[index % 4],
         "category": "identity" if index % 10 else long_id, "title": f"Synthetic finding {index} " + "long title " * 6,
         "framework_mappings": {"cis_m365_v7": [f"{index}.1.1"], "mitre_attack": ["T1078.004", "T1098.001", "T1556"]}}
        for index in range(1000)
    ]
    pack = {"summary": {"risk": {"grade": "high", "score": 71},
                        "severity_counts": {"critical": 250, "high": 250, "medium": 250, "low": 250}}}
    return pack, findings


@pytest.mark.parametrize("width", [40, 60, 80, 120])
def test_demo_summary_fits_the_terminal_with_a_thousand_findings_and_keeps_exact_counts(width: int) -> None:
    from auditex.demo import _step_summary

    pack, findings = _thousand_findings()
    stream = io.StringIO()
    _step_summary(_console(width, stream), pack, findings)
    text = stream.getvalue()

    assert _fits(text, width) == []
    assert "CRITICAL 250" in text and "LOW 250" in text
    assert re.search(r"identity\s+█+ 900", text) and "1000 findings in total" in text
    assert "Bars are scaled to fit; the numbers are exact counts." in " ".join(text.split())
    assert "x" * 40 in text  # the long category name is printed whole
    assert max(line.count("█") for line in text.splitlines()) <= width - 14


@pytest.mark.parametrize("width", [40, 60, 80, 120])
def test_demo_walkthrough_fits_the_terminal_with_a_long_sample_path(tmp_path: Path, width: int) -> None:
    stream = io.StringIO()
    long_dir = tmp_path / ("a-very-long-folder-name-" * 3)
    sample = long_dir / "my_known_bad_result_with_a_long_file_name.json"
    long_dir.mkdir()
    sample.write_bytes((REPO_ROOT / FALLBACK_SAMPLE).read_bytes())

    rc = run_demo(DemoOptions(out_dir=long_dir / "demo", sample=sample, pause=False, html=True, stream=stream, width=width))

    text = stream.getvalue()
    assert rc == 0, text
    assert _fits(text, width) == [], _fits(text, width)
    assert str(long_dir / "demo" / "explorer.html") in text.replace("file://", "")


def _seed_demo_result(out: Path, tenant: str, name: str, pack: object) -> Path:
    run = out / f"{tenant}-{name}"
    (run / "checkpoints").mkdir(parents=True)
    (run / "reports").mkdir()
    (run / "run-manifest.json").write_text(json.dumps({"run_id": name, "tenant_name": tenant}), encoding="utf-8")
    (run / "validation.json").write_text('{"valid": true}', encoding="utf-8")
    (run / "checkpoints/checkpoint-state.json").write_text(json.dumps({"collectors": {
        "identity": {"status": "partial", "item_count": 7}, "security": {"status": "ok", "item_count": 11},
    }}), encoding="utf-8")
    if pack is not None:
        (run / "reports/report-pack.json").write_text(json.dumps(pack), encoding="utf-8")
    return run


def test_demo_collector_lines_show_the_recorded_status_word_and_no_tick_for_a_partial(tmp_path: Path, monkeypatch) -> None:
    from auditex import demo

    sample = tmp_path / "optionally-partial.json"
    sample.write_text('{"identity": {}, "security": {}, "intune": {}}', encoding="utf-8")

    def fake_run(_sample, out, tenant, name, **kwargs):
        _seed_demo_result(out, tenant, name, {"findings": []})
        return 0

    monkeypatch.setattr(demo, "run_offline", fake_run)
    monkeypatch.setattr(demo, "_step_handoff", lambda *_: True)
    stream = io.StringIO()
    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", sample=sample, pause=False, html=False, stream=stream)) == 0
    lines = stream.getvalue().splitlines()

    assert [line for line in lines if line.lstrip().startswith(("✔ identity", "! identity"))] == ["  ! identity: 7 records, partial"]
    assert "  ✔ security: 11 records, ok" in lines
    assert "  ! intune: records not recorded, status not recorded" in lines
    assert "  Bundle contract: valid" in lines


@pytest.mark.parametrize("pack", [None, {"findings": None}, {"findings": [7]}, "invalid report"])
def test_demo_refuses_unreadable_findings_instead_of_claiming_an_empty_register(tmp_path: Path, monkeypatch, pack) -> None:
    from auditex import demo

    sample = tmp_path / "supplied.json"
    sample.write_text("{}", encoding="utf-8")

    def fake_run(_sample, out, tenant, name, **kwargs):
        _seed_demo_result(out, tenant, name, pack)
        return 0

    monkeypatch.setattr(demo, "run_offline", fake_run)
    monkeypatch.setattr(demo, "_step_handoff", lambda *_: pytest.fail("unreadable report reached handoff"))
    stream = io.StringIO()

    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", sample=sample, pause=False, html=False, stream=stream)) == 1
    assert "The report pack has no readable findings register." in stream.getvalue()
    assert "No findings in this run." not in stream.getvalue()


def test_clean_before_and_after_demo_reads_the_empty_packed_registers(tmp_path: Path, monkeypatch) -> None:
    from auditex import demo

    sample = tmp_path / demo.DEMO_SAMPLE.name
    sample.write_text("{}", encoding="utf-8")
    sample.with_name(demo.REMEDIATED_SAMPLE.name).write_text("{}", encoding="utf-8")
    monkeypatch.setattr(demo, "resolve_resource_path", lambda *_: sample)
    monkeypatch.setattr(demo, "_step_handoff", lambda *_: True)
    dates = []

    def fake_run(_sample, out, tenant, name, *, as_of, **kwargs):
        dates.append((name, as_of))
        run = _seed_demo_result(out, tenant, name, {"findings": []})
        assert not (run / "findings/findings.json").exists()
        return 0

    monkeypatch.setattr(demo, "run_offline", fake_run)
    stream = io.StringIO()

    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", pause=False, html=False, stream=stream)) == 0
    assert dates == [(demo.DEMO_RUN_NAME, demo.DEMO_AS_OF), ("after-fixes", demo.DEMO_AS_OF)]
    assert "No findings in this run." in stream.getvalue()
    assert "Findings: 0 → 0   resolved 0" in stream.getvalue()


def test_supplied_demo_filenames_do_not_select_the_bundled_date_or_remediation(tmp_path: Path, monkeypatch) -> None:
    from datetime import UTC, datetime

    from auditex import demo

    paths = [tmp_path / demo.DEMO_SAMPLE.name, tmp_path / "renamed.json"]
    for path in [*paths, tmp_path / demo.REMEDIATED_SAMPLE.name]:
        path.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(demo, "_step_handoff", lambda *_: True)
    calls = []

    def fake_run(path, out, tenant, name, *, as_of, **kwargs):
        calls.append((path.name, as_of))
        _seed_demo_result(out, tenant, name, {"findings": []})
        return 0

    monkeypatch.setattr(demo, "run_offline", fake_run)
    date = datetime(2026, 11, 3, tzinfo=UTC)
    for index, (path, as_of) in enumerate([(paths[0], None), (paths[1], None), (paths[0], date)]):
        stream = io.StringIO()
        assert run_demo(DemoOptions(out_dir=tmp_path / f"demo-{index}", sample=path, as_of=as_of, pause=False,
                                    html=False, stream=stream)) == 0
        assert "re-audit" not in stream.getvalue()

    assert calls == [(paths[0].name, None), (paths[1].name, None), (paths[0].name, date)]


def test_demo_marks_a_collector_without_a_recorded_status_and_a_missing_verdict() -> None:
    from auditex.demo import _verdict

    console = _console(80)
    assert _verdict(console, {"valid": True}) == "valid"
    assert _verdict(console, {"valid": False}) == "INVALID"
    assert _verdict(console, {}) == "not recorded"


def test_demo_names_a_supplied_sample_by_its_provenance_and_the_bundled_one_as_fictional(tmp_path: Path) -> None:
    bundled, supplied = io.StringIO(), io.StringIO()
    run_demo(DemoOptions(out_dir=tmp_path / "a", pause=False, html=False, stream=bundled))
    run_demo(DemoOptions(out_dir=tmp_path / "b", sample=REPO_ROOT / FALLBACK_SAMPLE, pause=False, html=False, stream=supplied))

    assert "All data is fictional and replayed offline" in bundled.getvalue()
    flat = " ".join(supplied.getvalue().split())
    assert "supplied sample known_bad_result.json" in flat
    assert "All data is fictional" not in flat
    assert "does not claim its data is fictional" in flat


def test_demo_shows_examples_as_examples_and_qualifies_missing_coverage(tmp_path: Path) -> None:
    stream = io.StringIO()
    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", pause=False, html=False, stream=stream)) == 0
    text = stream.getvalue()

    assert "Examples only: replace each <placeholder>" in text
    assert "first mapping, examples of where it lands, not a compliance result" in " ".join(text.split())
    # Both bundled runs are complete, so the fix is not shown with a doubt about its coverage.
    assert "Coverage: no gaps recorded in either run." in text
    assert re.search(r"(\d+) proof rows for (\d+) findings: \1 supported\.", text)


def test_demo_before_after_coverage_is_not_read_as_zero_when_unrecorded() -> None:
    from auditex.demo import summary_gap_count

    assert summary_gap_count({}) is None and summary_gap_count(None) is None
    assert summary_gap_count({"coverage_gap_count": 0}) == 0
    assert summary_gap_count({"coverage_gaps": [{}, {}]}) == 2


def test_demo_proof_line_separates_mixed_proof_accepted_risk_and_missing_rows() -> None:
    from auditex.demo import _step_evidence

    findings = [{"id": f"f{n}", "severity": "high", "title": "T", "status": "accepted_risk" if n == 4 else "open"}
                for n in range(5)]
    pack = {"proof_table": [
        {"finding_id": "f0", "proof_status": "supported"}, {"finding_id": "f1", "proof_status": "partially_supported"},
        {"finding_id": "f2", "proof_status": "unsupported"}, {"finding_id": "f3", "proof_status": "supported"},
    ]}
    stream = io.StringIO()
    _step_evidence(_console(100, stream), Path("."), pack, findings)
    text = " ".join(stream.getvalue().split())

    assert "4 proof rows for 5 findings: 1 partially supported, 2 supported, 1 unsupported, 1 with no proof row" in text
    assert "1 are accepted risk" in text and "not proof they are safe" in text


def test_demo_baselines_name_unassessed_controls() -> None:
    from auditex.demo import _step_detection_and_baselines

    pack = {"baseline_alignment": {"frameworks": {"cis_m365_v7": {"status_counts": {"fail": 2, "pass": 3, "not_assessed": 7}}}}}
    stream = io.StringIO()
    _step_detection_and_baselines(_console(100, stream), pack)

    assert "2 fail" in stream.getvalue() and "7 not assessed" in stream.getvalue()


def test_demo_and_explorer_label_cis_versions_independently() -> None:
    from auditex.demo import _step_detection_and_baselines, _step_summary
    from auditex.explorer import _baselines

    alignment = {"frameworks": {
        "cis_m365_v8": {"status_counts": {"fail": 1}},
        "cis_m365_v7": {"status_counts": {"pass": 1}},
    }}
    pack = {"baseline_alignment": alignment}
    findings = [{"id": "synthetic", "title": "Example finding", "severity": "high",
                 "framework_mappings": {"cis_m365_v7": ["old"], "cis_m365_v8": ["new"], "cis_m365_v3": ["legacy"]}}]
    stream = io.StringIO()
    console = _console(100, stream)
    _step_summary(console, pack, findings)
    _step_detection_and_baselines(console, pack)

    output = stream.getvalue()
    assert "CIS v8 new, CIS v7 old, CIS v3 legacy" in output
    assert re.search(r"CIS M365 v8\s+1 fail", output)
    assert re.search(r"CIS M365 v7\s+0 fail\s+1 pass", output)
    assert [(card["key"], card["short"]) for card in _baselines(alignment)["frameworks"]] == [
        ("cis_m365_v8", "CIS M365 v8"), ("cis_m365_v7", "CIS M365 v7"),
    ]


def test_demo_edit_and_restore_steps_show_the_returned_verdict_including_an_unexpected_one(tmp_path: Path, monkeypatch) -> None:
    import auditex.reporting as reporting
    from auditex.demo import _step_handoff

    run_dir = _known_bad_run(tmp_path)
    real = reporting.verify_enterprise_handoff_pack
    monkeypatch.setattr(reporting, "verify_enterprise_handoff_pack", lambda pack: {**real(pack), "valid": True, "issues": []})
    stream = io.StringIO()
    _step_handoff(_console(100, stream), run_dir, tmp_path / "out")
    text = stream.getvalue()

    assert "verify again: valid - unexpected: the edit was not caught" in text

    calls = iter([None, "edit", "restore"])
    monkeypatch.setattr(reporting, "verify_enterprise_handoff_pack",
                        lambda pack: {**real(pack), "valid": False, "issues": [{"code": "checksum_mismatch"}]} if next(calls) == "restore" else real(pack))
    stream = io.StringIO()
    _step_handoff(_console(100, stream), run_dir, tmp_path / "out2")
    assert "Restore the file, verify again: INVALID - unexpected: the restored pack should verify" in stream.getvalue()


def test_demo_colour_free_pipe_and_eof_behaviour() -> None:
    answers: list[str] = []

    def eof(prompt: str) -> str:
        answers.append(prompt)
        raise EOFError

    tty = _Tty()
    import os

    old = os.environ.get("NO_COLOR")
    os.environ["NO_COLOR"] = "1"
    try:
        console = _console(80, tty, pause=True, input_fn=eof)
        assert console.colour is False and console.pause_enabled is True
        console.heading("A step")
        console.pause()
        console.pause()
    finally:
        os.environ.pop("NO_COLOR", None) if old is None else os.environ.__setitem__("NO_COLOR", old)

    assert len(answers) == 1 and console.pause_enabled is False
    assert "\033[" not in tty.getvalue()
    piped = _console(80, io.StringIO(), pause=True)
    assert piped.pause_enabled is False and piped.colour is False
