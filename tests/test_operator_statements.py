"""What Auditex tells the operator and the reader of a report about a run: no all-clear for what nobody looked at."""
from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph, load, run_collectors

from auditex.cli import main, verify_customer_pack, write_customer_pack
from auditex.report_render import render_report

DOMAINS = [{"id": "contoso.example", "isVerified": True, "isDefault": True, "authenticationType": "Managed"}]


@pytest.fixture(scope="module")
def narrow(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A clean live run of one collector out of all."""
    with pytest.MonkeyPatch.context() as patch:
        code, run_dir = run_collectors(patch, tmp_path_factory.mktemp("narrow"), FakeGraph({"/domains": DOMAINS}), "domains_hybrid")
    assert code == 0 and load(run_dir, "findings/findings.json") in (None, [])
    return run_dir


@pytest.fixture(scope="module")
def refused(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The administrators, users and policies could not be read, so nothing about them was judged."""
    errors = {key: (403, "Forbidden") for key in (
        "/users", "/roleManagement/directory/roleDefinitions", "/roleManagement/directory/roleAssignments", "/identity/conditionalAccess/policies")}
    with pytest.MonkeyPatch.context() as patch:
        code, run_dir = run_collectors(patch, tmp_path_factory.mktemp("refused"), FakeGraph({"/domains": DOMAINS}, errors=errors), "identity,conditional_access")
    assert code == 1
    return run_dir


def _render(run_dir: Path, name: str, profile: str = "shareable") -> str:
    return Path(render_report(run_dir=str(run_dir), format_name=name, profile=profile)["output_path"]).read_text(encoding="utf-8")


# ---- A run of a few collectors is complete only for those --------------------------------------------------------


@pytest.mark.parametrize("name", ["md", "html"])
def test_a_report_on_a_few_collectors_gives_no_all_clear(narrow: Path, name: str) -> None:
    text = _render(narrow, name)

    assert "Every surface was read in full" not in text and "complete, no findings" not in text
    assert "complete for the selected collectors, no findings. 1 of 34 collectors" in text
    assert "no clear result for the rest of the tenant" in text
    assert "Not selected" in text and "conditional_access" in text


def test_the_customer_pack_says_it_too(narrow: Path, tmp_path: Path) -> None:
    write_customer_pack(str(narrow), str(tmp_path / "pack"))
    assert verify_customer_pack(str(tmp_path / "pack"))["valid"] is True
    report = (tmp_path / "pack" / "report.md").read_text(encoding="utf-8")
    for name in ("README.md", "handoff.md"):
        assert "Audit quality: complete for the selected collectors (1 of 34)" in (tmp_path / "pack" / name).read_text(encoding="utf-8"), name
    assert len(load(tmp_path / "pack", "handoff.json")["unselected_collectors"]) == 33

    assert "complete for the selected collectors, no findings. 1 of 34 collectors" in report
    assert "complete, no findings" not in report


def test_the_exports_name_what_was_not_selected(narrow: Path) -> None:
    listed = json.loads(_render(narrow, "json"))["unselected_collectors"]
    assert len(listed) == 33 and "identity" in listed and "domains_hybrid" not in listed
    # These state whether the coverage was complete, so they say it where the contract promises; a CSV states nothing.
    invocation = json.loads(_render(narrow, "sarif"))["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is True
    assert [row["level"] for row in invocation["toolExecutionNotifications"]] == ["note"]
    assert "1 of 34 collectors were selected" in invocation["toolExecutionNotifications"][0]["message"]["text"]
    result = json.loads(_render(narrow, "oscal"))["assessment-results"]["results"][0]
    assert "1 of 34 collectors were selected" in result["remarks"]


def _with_selection(run_dir: Path, target: Path, names: Any) -> Path:
    shutil.copytree(run_dir, target)
    path = target / "run-manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    for key in ("selected_collectors", "collectors"):
        manifest.pop(key, None)
        if names is not None:
            manifest[key] = names
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return target


def test_a_run_of_every_collector_keeps_the_all_clear(narrow: Path, tmp_path: Path) -> None:
    from auditex.collector_scope import selectable_collectors

    run_dir = _with_selection(narrow, tmp_path / "all", sorted(selectable_collectors("m365")))
    text = _render(run_dir, "md", profile="local")
    assert "complete, no findings. Every surface was read in full" in text and "Not selected" not in text
    assert "unselected_collectors" not in json.loads(_render(run_dir, "json", profile="local"))


def test_a_run_that_records_no_selection_is_no_clear_result(narrow: Path, tmp_path: Path) -> None:
    run_dir = _with_selection(narrow, tmp_path / "none", None)
    for name, key in (("summary.json", "collectors"), ("data-handling.json", "collectors")):
        payload = load(run_dir, name)
        payload.pop(key, None)
        (run_dir / name).write_text(json.dumps(payload), encoding="utf-8")
    text = _render(run_dir, "md", profile="local")
    assert "Not selected" not in text and "of 34 collectors" not in text
    assert "complete, no findings. Every surface" not in text and "does not record which collectors" in text


# ---- The last line on the console --------------------------------------------------------------------------------


def _console(caplog: pytest.LogCaptureFixture) -> str:
    return "\n".join(record.getMessage() for record in caplog.records)


def test_the_console_says_whether_a_run_is_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    code, run_dir = run_collectors(monkeypatch, tmp_path, FakeGraph({"/domains": DOMAINS}), "domains_hybrid", name="clean")
    assert code == 0
    assert "Complete in " in _console(caplog) and f"Output in {run_dir}" in _console(caplog) and "Partial" not in _console(caplog)

    caplog.clear()
    fake = FakeGraph({"/domains": DOMAINS}, errors={"/users": (403, "Forbidden")})
    code, run_dir = run_collectors(monkeypatch, tmp_path, fake, "domains_hybrid,identity", name="partial")
    gaps = len(load(run_dir, "run-manifest.json")["coverage_gaps"])
    assert code == 1 and gaps
    assert f"Partial: {gaps} coverage gap" in _console(caplog) and f"Output in {run_dir}" in _console(caplog)
    assert "Complete" not in _console(caplog)


def test_the_console_says_whether_an_offline_run_is_partial(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"identity": {"users": {"error": "Forbidden", "error_class": "insufficient_permissions"}}}), encoding="utf-8")
    code = main(["run", "--offline", "--sample", str(sample), "--tenant-name", "t", "--out", str(tmp_path / "out"), "--run-name", "r"])
    status = load(tmp_path / "out" / "t-r", "run-manifest.json")["overall_status"]
    assert (code, status) == (1, "partial")
    assert "Partial: " in _console(caplog)


# ---- The explorer: a conclusion only on what was read ------------------------------------------------------------


def test_the_explorer_claims_nothing_about_critical_issues_it_could_not_look_for(refused: Path) -> None:
    from auditex.explorer import _verdict, build_explorer_data

    model = json.dumps(build_explorer_data(refused))
    assert "No critical issues remain" not in model
    counts = {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
    coverage = {"selected": 34, "all": 34, "verified": 34, "not_verified": 0, "not_selected": 0}
    verdict, _ = _verdict("medium", counts, [], [], coverage, None, [])
    assert verdict.startswith("No critical or high-severity finding is open in what was read.")
    assert "No critical finding is open in what was read." in model
    assert "Some areas were not checked" in model


def test_the_explorer_names_a_way_that_exists_to_widen_a_run(narrow: Path) -> None:
    from auditex.explorer import build_explorer_data

    model = json.dumps(build_explorer_data(narrow))
    assert "fuller preset" not in model and "--collectors" in model
    script = Path("src/auditex/explorer_assets/explorer.js").read_text(encoding="utf-8")
    assert "fuller preset" not in script


# ---- A clean run has no blockers file, and that is not missing evidence --------------------------------------------


def test_a_run_without_blockers_misses_nothing(narrow: Path) -> None:
    from auditex.mcp_server import list_blockers, list_blockers_raw

    assert not (narrow / "blockers" / "blockers.json").exists()
    for answer in (list_blockers_raw(str(narrow)), list_blockers(str(narrow))):
        assert answer["evidence_missing"] is False and answer["blockers"] == []
        assert answer["citation_summary"]["evidence_missing"] is False
        assert [row["artifact_path"] for row in answer["citations"]] == ["run-manifest.json"]
    assert "blockers/blockers.json" not in render_report(run_dir=str(narrow), format_name="md", profile="local")["evidence_missing"]


def test_a_recorded_blocker_without_its_file_is_missing(refused: Path, tmp_path: Path) -> None:
    from auditex.mcp_server import list_blockers_raw

    run_dir = tmp_path / "run"
    shutil.copytree(refused, run_dir)
    (run_dir / "blockers" / "blockers.json").unlink()
    manifest = load(run_dir, "run-manifest.json")
    del manifest["blockers_path"]  # a file the manifest names and the folder lacks is refused before this
    (run_dir / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    answer = list_blockers_raw(str(run_dir))
    assert answer["evidence_missing"] is True and "blockers" not in answer
    assert "blockers/blockers.json" in render_report(run_dir=str(run_dir), format_name="md", profile="local")["evidence_missing"]


def test_the_guided_run_says_zero_blockers(narrow: Path) -> None:
    from auditex.guided import _closing_block

    lines = _closing_block(rc=0, duration=1.0, renderer=None, folder=narrow, out_dir=narrow.parent, report_format=None, report_path=None,
                           report_error=None, ambiguous=False)
    assert "Blockers: 0" in lines


def test_a_proof_table_without_findings_misses_nothing(narrow: Path) -> None:
    from auditex.report_ledgers import proof_table

    table = proof_table(narrow)
    assert table["findings_source"] == "empty" and table["proof_table"] == [] and table["evidence_missing"] is False


# ---- Cases from the review of this change ------------------------------------------------------------------------


def test_an_opt_in_collector_counts_as_not_selected(narrow: Path, tmp_path: Path) -> None:
    """Power Platform, Power BI and six more are off by default. A run of all the default ones did not read them."""
    from auditex.collector_scope import collector_definitions

    default = sorted(name for name, row in collector_definitions().items() if row.get("enabled"))
    run_dir = _with_selection(narrow, tmp_path / "default", default)
    text = _render(run_dir, "md", profile="local")
    assert "26 of 34 collectors ran" in text and "power_platform" in text and "opt-in" in text
    assert "exchange," not in text.split("Not selected", 1)[1].splitlines()[0]  # retired collectors cannot be selected


@pytest.mark.parametrize("resumed", [False, True])
def test_a_refused_collector_is_never_called_not_selected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resumed: bool) -> None:
    from auditex.explorer import build_explorer_data
    from auditex.guided import _closing_block
    from auditex.mcp_server import list_blockers_raw

    fake = FakeGraph({"/domains": DOMAINS}, errors={key: (403, "Forbidden") for key in (
        "/identity/conditionalAccess/policies", "/identity/conditionalAccess/namedLocations", "/identity/conditionalAccess/authenticationStrength/policies")})
    _, run_dir = run_collectors(monkeypatch, tmp_path, fake, "domains_hybrid,conditional_access", "--probe-first")
    if resumed:
        run_collectors(monkeypatch, tmp_path, fake, "domains_hybrid", "--resume-from", str(run_dir))
    line = next(row for row in _render(run_dir, "md").splitlines() if row.startswith("- Not selected"))
    assert "conditional_access" not in line and "2 of 34" not in line
    assert "conditional_access" not in json.loads(_render(run_dir, "json"))["unselected_collectors"]
    row = next(row for row in _find(build_explorer_data(run_dir), "collector") if row["collector"] == "conditional_access")
    assert row["status"] == "not_verified"
    if resumed:  # nothing blocked the last session, which says nothing about the run
        assert list_blockers_raw(str(run_dir))["evidence_missing"] is True
        lines = _closing_block(rc=1, duration=1.0, renderer=None, folder=run_dir, out_dir=tmp_path, report_format=None, report_path=None,
                               report_error=None, ambiguous=False)
        assert "Blockers: not recorded" in lines


def _find(value: Any, key: str) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return ([value] if key in value and "permissions" in value else []) + [row for item in value.values() for row in _find(item, key)]
    return [row for item in value for row in _find(item, key)] if isinstance(value, list) else []


def test_a_run_with_gaps_is_not_called_complete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    """A read that is skipped on purpose keeps the status ok; the report still says incomplete."""
    caplog.set_level(logging.INFO)
    code, run_dir = run_collectors(monkeypatch, tmp_path, FakeGraph(), "sharepoint_access")
    gaps = len(load(run_dir, "run-manifest.json")["coverage_gaps"])
    assert code == 0 and gaps
    assert f"Finished with {gaps} coverage gap(s) in " in _console(caplog) and "Complete" not in _console(caplog)

    from auditex.guided import _closing_block

    summary = (run_dir / "summary.md").read_text(encoding="utf-8")
    assert f"- Outcome: Finished with {gaps} coverage gap(s)" in summary and "Outcome: Complete" not in summary
    lines = _closing_block(rc=0, duration=1.0, renderer=None, folder=run_dir, out_dir=tmp_path, report_format=None, report_path=None,
                           report_error=None, ambiguous=False)
    assert "Outcome: FINISHED WITH GAPS (exit code 0)" in lines and f"Coverage: not complete, {gaps} gaps" in lines


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    """A live probe that could read everything it tried, and what it printed."""
    import contextlib
    import io

    from support import FAKE_CERTIFICATE_ARGS, use_fake_certificate

    from azure_tenant_audit import probe as probe_module

    out = tmp_path_factory.mktemp("probe")
    stderr = io.StringIO()
    with pytest.MonkeyPatch.context() as patch, contextlib.redirect_stderr(stderr):
        use_fake_certificate(patch)
        patch.setattr(probe_module, "GraphClient", lambda auth, **kwargs: FakeGraph({"/domains": DOMAINS}))
        main(["probe", "live", "--tenant-name", "acme", "--tenant-id", "t-1", "--client-id", "constructed-app", *FAKE_CERTIFICATE_ARGS,
              "--mode", "app", "--surface", "domains_hybrid", "--out", str(out), "--run-name", "p"])
    return next(path.parent for path in out.glob("*/run-manifest.json")), stderr.getvalue()


def test_a_probe_is_an_access_check_and_no_result(probe: tuple[Path, str]) -> None:
    from auditex.explorer import build_explorer_data

    run_dir, printed = probe
    assert "Probe finished" in printed and str(run_dir) in printed and "Complete" not in printed
    for name in ("md", "html"):
        text = _render(run_dir, name)
        assert "access check only" in text and "Every surface was read in full" not in text and "no findings." not in text
    assert json.loads(_render(run_dir, "json"))["access_check_only"] is True
    for name in ("sarif", "oscal", "csv"):
        assert "judges no rule" in _render(run_dir, name), name
    assert "- Outcome: Probe finished" in (run_dir / "summary.md").read_text(encoding="utf-8")
    assert "run the audit again" not in _render(run_dir, "md")
    model = json.dumps(build_explorer_data(run_dir))
    assert "judges no rule" in model and "auditex run" in model and "--collectors" not in model
    data = build_explorer_data(run_dir)
    row = next(row for row in _find(data, "collector") if row["collector"] == "domains_hybrid")
    assert (row["status"], row["reason"]) == ("verified", "Readable: the probe read a sample")
    assert not [banner for banner in data["banners"] if banner["title"].startswith(("Limited run", "Partial run"))]


@pytest.mark.parametrize(("platform", "rows", "advice"), [
    ("m365", {}, "--collectors"), ("m365", {"identity": "not_verified"}, "Resolve what stopped the reads of"), ("google_workspace", {}, ""),
])
def test_the_advice_on_routes_can_be_followed(platform: str, rows: dict[str, str], advice: str) -> None:
    from auditex.explorer import _GRAPH_COLLECTORS, _route_evaluation

    collectors = [{"collector": name, "status": rows["identity"], "reason": "Forbidden"} for name in _GRAPH_COLLECTORS] if rows else []
    answer = _route_evaluation([], collectors, {}, platform=platform)
    assert answer["state"] == "not_evaluated" and (advice in answer["advice"] if advice else answer["advice"] == "")
    if platform == "google_workspace":
        assert "Microsoft 365" in answer["reason"]


@pytest.mark.parametrize("selected", [5, "domains_hybrid", {"a": 1}, [None, 3]])
def test_a_damaged_selection_stops_no_page(narrow: Path, tmp_path: Path, selected: Any) -> None:
    from auditex.explorer import build_explorer_data

    run_dir = tmp_path / "run"
    shutil.copytree(narrow, run_dir)
    manifest = load(run_dir, "run-manifest.json")
    (run_dir / "run-manifest.json").write_text(json.dumps({**manifest, "selected_collectors": selected}), encoding="utf-8")
    assert build_explorer_data(run_dir)["coverage"]["selected"] == 1
    assert "1 of 34 collectors ran" in _render(run_dir, "md", profile="local")


def _with_manifest(run_dir: Path, target: Path, **fields: Any) -> Path:
    shutil.copytree(run_dir, target)
    manifest = {**load(target, "run-manifest.json"), **fields}
    (target / "run-manifest.json").write_text(json.dumps({key: value for key, value in manifest.items() if value is not None}), encoding="utf-8")
    return target


def test_an_older_google_run_is_measured_against_the_google_collectors(narrow: Path, tmp_path: Path) -> None:
    """Its manifest names no platform; the record of data handling does."""
    run_dir = _with_manifest(narrow, tmp_path / "run", platform=None, selected_collectors=["google_directory"], collectors=["google_directory"])
    handling = load(run_dir, "data-handling.json")
    (run_dir / "data-handling.json").write_text(
        json.dumps({**handling, "platform": "google_workspace", "collectors": ["google_directory"]}), encoding="utf-8")
    (run_dir / "summary.json").write_text(json.dumps({**load(run_dir, "summary.json"), "collectors": [{"name": "google_directory"}]}), encoding="utf-8")
    listed = json.loads(_render(run_dir, "json", profile="local"))["unselected_collectors"]
    assert listed and all(name.startswith("google_") for name in listed) and "google_directory" not in listed


def test_a_retired_collector_is_no_part_of_the_count(narrow: Path, tmp_path: Path) -> None:
    from auditex.explorer import build_explorer_data
    from auditex.report_handoff import enterprise_handoff

    names = ["domains_hybrid", "exchange"]
    run_dir = _with_manifest(narrow, tmp_path / "run", selected_collectors=names, collectors=names)
    quality = enterprise_handoff(run_dir)["quality"]
    assert (quality["selected_collector_count"], quality["selectable_collector_count"]) == (1, 34)
    assert "1 of 34 collectors ran" in _render(run_dir, "md", profile="local")
    coverage = build_explorer_data(run_dir)["coverage"]
    assert (coverage["selected"], coverage["all"]) == (1, 34)


@pytest.mark.parametrize("damage", ["missing", "malformed", "link"])
def test_a_damaged_preflight_plan_stops_no_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, damage: str) -> None:
    from auditex.explorer import build_explorer_data
    from auditex.report_handoff import enterprise_handoff

    refused_reads = {key: (403, "Forbidden") for key in (
        "/identity/conditionalAccess/policies", "/identity/conditionalAccess/namedLocations", "/identity/conditionalAccess/authenticationStrength/policies")}
    _, run_dir = run_collectors(
        monkeypatch, tmp_path, FakeGraph({"/domains": DOMAINS}, errors=refused_reads), "domains_hybrid,conditional_access", "--probe-first")
    plan = run_dir / load(run_dir, "run-manifest.json")["preflight_path"]
    plan.unlink()
    if damage == "malformed":
        plan.write_text("[", encoding="utf-8")
    elif damage == "link":
        plan.symlink_to(run_dir / "summary.json")
    text = _render(run_dir, "md", profile="local")
    assert "fails its integrity check" in text
    # The refused collector is still known from the coverage gaps of the manifest.
    assert "conditional_access" not in next(row for row in text.splitlines() if row.startswith("- Not selected"))
    assert build_explorer_data(run_dir)["coverage"]["selected"] == enterprise_handoff(run_dir)["quality"]["selected_collector_count"] == 2


@pytest.mark.parametrize("read", [True, False])
def test_an_unread_retired_collector_still_makes_an_older_run_partial(narrow: Path, tmp_path: Path, read: bool) -> None:
    """It is no part of the counts, but a gap it left is still a gap."""
    from auditex.explorer import build_explorer_data

    names = ["domains_hybrid", "exchange"]
    run_dir = _with_manifest(narrow, tmp_path / "run", selected_collectors=names, collectors=names)
    ledger = load(run_dir, "normalized/coverage_ledger.json")
    ledger["records"] = [row for row in ledger["records"] if row["collector"] != "exchange"] + [
        {"collector": "exchange", "coverage_status": "complete" if read else "blocked_permission", "item_count": 1}]
    (run_dir / "normalized" / "coverage_ledger.json").write_text(json.dumps(ledger), encoding="utf-8")
    data = build_explorer_data(run_dir)
    assert {row["collector"]: row["status"] for row in data["collectors"]}["exchange"] == ("verified" if read else "not_verified")
    assert [banner["title"] for banner in data["banners"] if banner["title"].startswith("Partial run")] == (
        [] if read else ["Partial run \u00b7 retired collector exchange not verified"])
