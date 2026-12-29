"""Explorer data truth: scope and denominators (#213), comparisons (#209), illustrative sequences (#212), run identity (#216).

Payload checks use the Python builders on synthetic fixtures (the Halcyon demo tenant, and small hand-made payloads). Rendered
text is checked by running the shipped ``explorer.js`` under Node with a tiny DOM stub (``explorer_dom_harness.js``): no
browser, no network. Those tests skip when Node is not installed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_explorer_layout_responsive import _run_js

from auditex.demo import DEMO_AS_OF
from auditex.explorer import (
    _acceptance,
    _assertions,
    _attack_paths,
    _banners,
    _classify_pair,
    _collected_label,
    _compare,
    _detection,
    _instant,
    _paths_note,
    _route_evaluation,
    _verdict,
    build_explorer_bundle,
    build_explorer_data,
    render_explorer_html,
)
from azure_tenant_audit.autopilot import build_attack_paths
from azure_tenant_audit.cli import run_offline

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "demo_tenant"
HARNESS = Path(__file__).with_name("explorer_dom_harness.js")
SCRIPT = REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node is not installed")


@pytest.fixture(scope="module")
def three_runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("truth")
    assert run_offline(DEMO_DIR / "demo_tenant.json", root, "halcyon", "before", as_of=DEMO_AS_OF) == 0
    assert run_offline(DEMO_DIR / "demo_tenant_remediated.json", root, "halcyon", "after", as_of=DEMO_AS_OF) == 0
    assert run_offline(DEMO_DIR / "demo_tenant_remediated.json", root, "halcyon", "latest", as_of=DEMO_AS_OF) == 0
    return {name: root / f"halcyon-{name}" for name in ("before", "after", "latest")}


def _write_findings(run: Path, rows: list[dict[str, Any]]) -> None:
    """Replace the run's findings in every source the Explorer reads: the report pack first, then findings.json."""
    (run / "findings" / "findings.json").write_text(json.dumps(rows), encoding="utf-8")
    pack_path = run / "reports" / "report-pack.json"
    if pack_path.exists():
        pack = json.loads(pack_path.read_text(encoding="utf-8"))
        if isinstance(pack.get("findings"), list):
            pack["findings"] = rows
            pack_path.write_text(json.dumps(pack), encoding="utf-8")


def _roundtrip(bundle: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(bundle, default=str))


def _render(tmp_path: Path, bundle: dict[str, Any], view: str, run: int = 0) -> dict[str, str]:
    data = tmp_path / f"bundle-{view}-{run}.json"
    data.write_text(json.dumps(bundle, default=str), encoding="utf-8")
    done = subprocess.run(
        [str(NODE), str(HARNESS), str(SCRIPT), str(data), view, str(run)],
        capture_output=True, text=True, timeout=60, check=False, cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _coverage(selected: int, verified: int, total: int) -> dict[str, int]:
    return {"verified": verified, "not_verified": selected - verified, "not_selected": total - selected, "all": total, "selected": selected}


# ----------------------------------------------------------------------------------------------- #213 scope and denominators


def test_one_omitted_source_gives_actual_selected_and_verified_counts() -> None:
    counts = {"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0}
    verdict, action = _verdict("medium", counts, [], [], _coverage(19, 19, 20), None, [], not_selected_names=["teams"])

    assert "19 of 20 collectors were selected and 19 of 19 selected collectors were verified" in verdict
    assert "1 collector not selected (teams)" in verdict
    assert "most of the tenant" not in verdict and "Only 19 of 20" not in verdict
    assert "teams" in action


def test_a_limited_run_still_leads_with_its_critical_findings_and_names_unverified_collectors() -> None:
    counts = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    coverage = _coverage(18, 17, 20)
    verdict, action = _verdict("critical", counts, [], [], coverage, None, [], not_selected_names=["teams", "intune"])

    assert verdict.startswith("1 critical issue is open in this tenant.")
    assert "18 of 20 collectors were selected and 17 of 18 selected collectors were verified" in verdict
    assert action.startswith("1 critical issue needs action this week.") and "Re-run with --collectors and the full list of collectors, teams, intune included," in action
    titles = [banner["title"] for banner in _banners(False, {}, "live", coverage, "full")]
    assert titles == ['Limited run · preset "full"', "Partial run · 1 of 18 selected collectors not verified"]


@pytest.mark.parametrize(("grade", "gap_severity"), [("medium", "medium"), ("high", "high")])
def test_a_grade_set_by_unread_evidence_says_so_and_names_the_surface(grade: str, gap_severity: str) -> None:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 2, "info": 0}
    gaps = [{"surface": "mail", "severity": gap_severity}, {"surface": "dns", "severity": "low"}]
    verdict, action = _verdict(grade, counts, [], [], _coverage(20, 20, 20), None, [], coverage_gaps=gaps)

    assert f"No {grade}-severity finding is open. Evidence that could not be read sets this grade: Mail flow." in verdict
    assert "2 other findings are open" in verdict and "needs the most work" not in verdict
    assert "Mail flow" in action and "0 " not in action
    # An open finding of the grade's own severity stays the first thing to do.
    _, action = _verdict(grade, {**counts, grade: 1}, [], [], _coverage(20, 20, 20), None, [], coverage_gaps=gaps)
    assert action == f"Next: 1 {grade}-severity item."


def test_a_recorded_section_gap_reaches_the_conclusion(three_runs: dict[str, Path], tmp_path: Path) -> None:
    run = tmp_path / "gap-copy"
    shutil.copytree(three_runs["before"], run)
    _write_findings(run, [])
    pack_path = run / "reports" / "report-pack.json"
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    pack["summary"].update(
        risk={"score": 19, "grade": "medium"}, coverage_gaps=[{"surface": "devices", "status": "partial", "severity": "medium", "collectors": ["intune"]}]
    )
    pack_path.write_text(json.dumps(pack), encoding="utf-8")

    data = build_explorer_data(run)

    assert "Evidence that could not be read sets this grade: Devices." in data["verdict"]
    assert "0 medium" not in data["action"] and "Devices" in data["action"]


def test_a_configuration_finding_never_asserts_that_mail_was_sent() -> None:
    row = {"severity": "critical", "area": "mail_flow", "status": "open", "rule_id": "exchange.forwarding_rule", "area_label": "Mail flow"}
    verdict, _ = _verdict("critical", {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}, [row], [], _coverage(20, 20, 20), None, [])

    assert "already being sent" not in verdict
    assert "setting alone does not show that mail was sent" in verdict


def test_open_distribution_excludes_accepted_risks_and_lists_them_separately(three_runs: dict[str, Path], tmp_path: Path) -> None:
    run = tmp_path / "accepted-copy"
    shutil.copytree(three_runs["before"], run)
    findings = json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))
    kept = findings[:3]
    kept[0].update(severity="high", status="open")
    kept[1].update(severity="high", status="open")
    kept[2].update(severity="medium", status="accepted_risk", waiver={"owner": "Owner", "reason": "Known", "expires_on": "2999-01-01"})
    _write_findings(run, kept)

    data = build_explorer_data(run)

    assert sum(data["open_counts"].values()) == data["open_count"] == 2
    assert data["accepted_count"] == 1 and data["accepted_counts"]["medium"] == 1
    assert sum(data["counts"].values()) == 3, "the all-findings counts stay as they were"
    assert "medium" not in {sev for sev, n in data["open_counts"].items() if n}


@needs_node
def test_overview_legend_totals_the_open_findings_and_names_the_accepted_ones(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    run = bundle["runs"][0]
    run["open_counts"] = {"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0}
    run["accepted_counts"] = {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
    run["open_count"], run["accepted_count"] = 2, 1

    text = _render(tmp_path, bundle, "overview")["view-overview"]

    assert "2 High 0 Medium" in text and "0 Critical" in text
    assert "Accepted risks, listed separately and not in this distribution: 1 (1 medium)." in text


def test_detection_shows_the_known_denominator_and_is_not_weighted(tmp_path: Path) -> None:
    coverage = {
        "score": 100,
        "signals": [{"name": "a", "title": "A", "status": "on"}] + [{"name": f"u{i}", "title": f"U{i}", "status": "unknown"} for i in range(4)],
    }

    detection = _detection(coverage, tmp_path)

    assert detection is not None
    assert detection["summary"] == "1 of 1 known signals enabled; 4 of 5 not verified and not counted"
    assert detection["note"] == detection["summary"] and detection["score"] == 100 and detection["known"] == 1
    assert "eighted" not in json.dumps(detection)


@pytest.mark.parametrize(("count", "names", "expected"), [
    (0, [], "0 risk-based policies enabled"),
    (1, ["Risk check"], "1 risk-based policy enabled: Risk check"),
    (10, [f"Policy {i}" for i in range(10)], "10 risk-based policies enabled: Policy 0"),
    (11, [f"Policy {i}" for i in range(10)], "11 risk-based policies enabled. Examples: Policy 0"),
    (27, ["Same name"] * 10, "27 risk-based policies enabled. Examples: Same name, Same name"),
    (2, ["Same name", "Same name"], "2 risk-based policies enabled: Same name, Same name"),
    (None, ["Legacy policy"], "Enabled risk-based policy count not recorded. Examples: Legacy policy"),
])
def test_risk_policy_detail_uses_the_recorded_count(tmp_path: Path, count: int | None, names: list[str], expected: str) -> None:
    artifact = "normalized/detection_signal_objects.json"
    (tmp_path / "normalized").mkdir()
    observed = {"policies": names}
    if count is not None:
        observed["policy_count"] = count
    (tmp_path / artifact).write_text(json.dumps({"records": [{"key": "risk", "observed_value": observed}]}), encoding="utf-8")
    detection = _detection({"score": 100, "signals": [{
        "name": "risk", "status": "on", "reason": "enabled_risk_policies",
        "evidence_ref": {"artifact_path": artifact, "record_key": "risk"},
    }]}, tmp_path)

    assert detection is not None and detection["signals"][0]["detail"].startswith(expected)


def test_detection_text_and_denominator_use_the_same_status(tmp_path: Path) -> None:
    signals = [{"name": "missing"}, {"name": "empty", "status": ""}, {"name": "other", "status": "unread"},
               {"name": "on", "status": "on"}, {"name": "off", "status": "off"}]

    detection = _detection({"score": 50, "signals": signals}, tmp_path)

    assert detection is not None
    assert [(row["status"], row["detail"]) for row in detection["signals"]] == [
        ("unknown", "Not verified"), ("unknown", "Not verified"), ("unknown", "Not verified"),
        ("on", "Verified on"), ("off", "Verified off"),
    ]
    assert detection["summary"] == "1 of 2 known signals enabled; 3 of 5 not verified and not counted"


def test_the_verdict_never_claims_general_detection_capability() -> None:
    detection = {"score": 100, "summary": "1 of 1 known signals enabled; 4 of 5 not verified and not counted"}
    verdict, _ = _verdict("low", {k: 0 for k in ("critical", "high", "medium", "low", "info")}, [], [], _coverage(20, 20, 20), detection, [])

    assert "can see an attack" not in verdict
    assert "Detection settings: 1 of 1 known signals enabled" in verdict


@needs_node
def test_overview_detection_and_compare_use_the_same_known_denominator(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"], three_runs["latest"]]))
    earlier = "1 of 1 known signals enabled; 4 of 5 not verified and not counted"
    later = "2 of 3 known signals enabled; 2 of 5 not verified and not counted"
    for run, statuses, score in zip(bundle["runs"], [
        ["on", "unknown", "unknown", "unknown", "unknown"], ["on", "on", "off", "unknown", "unknown"],
    ], [100, 67], strict=True):
        signals = [{"name": f"signal-{i}", "status": status} for i, status in enumerate(statuses)]
        run["detection"] = _detection({"score": score, "signals": signals}, tmp_path)
    bundle["compare"].update(det_before=100, det_after=67, det_before_note=earlier, det_after_note=later)

    overview = _render(tmp_path, bundle, "overview")
    detection = _render(tmp_path, bundle, "detection")["view-detection"]
    compare = _render(tmp_path, bundle, "compare")["view-compare"]

    for text in (overview["view-overview"], detection, compare):
        assert earlier in text
        assert "Weighted" not in text and "weighted" not in text
        assert "Could this tenant see an attack" not in text
    assert f"Detection, earlier: {earlier}. Later: {later}." in compare
    assert "Not scored" not in detection
    assert "Synthetic demo data · offline replay" in overview["ax-banners"]
    assert "No live tenant was contacted." in overview["ax-banners"]


def test_markdown_report_states_the_detection_denominator() -> None:
    from auditex.report_markdown import _render_markdown

    section = {"score": 100, "signals": [{"title": "A", "status": "on"}, {"title": "B", "status": "unknown"}, {"title": "C", "status": "unknown"}]}
    text = _render_markdown({"detection_coverage": section})

    assert "## Detection Coverage (score 100: 1 of 1 known signals enabled; 2 of 3 not verified and not counted)" in text


def test_notices_stay_distinct_and_come_before_the_page_they_qualify(three_runs: dict[str, Path], tmp_path: Path) -> None:
    from auditex.explorer import _banners

    banners = _banners(True, {}, "offline", {"not_selected": 1, "selected": 3, "all": 4, "not_verified": 0}, "quick",
                       {"status": "mismatch", "modified_count": 1}, None)

    assert [b["kind"] for b in banners] == ["integrity", "synthetic", "partial"]
    html = render_explorer_html(build_explorer_bundle([three_runs["before"]]))
    assert html.index('id="ax-banners"') < html.index('id="ax-main"')
    script = SCRIPT.read_text(encoding="utf-8")
    for label in ("Integrity notice", "Synthetic data", "Limited coverage"):
        assert label in script
    css = SCRIPT.with_name("explorer.css").read_text(encoding="utf-8")
    assert ".kind-integrity" in css and ".kind-partial" in css


# ----------------------------------------------------------------------------------------------- #209 comparisons


def _finding(ident: str, severity: str, status: str = "open") -> dict[str, Any]:
    return {"id": ident, "title": f"Title {ident}", "object": f"obj-{ident}", "severity": severity, "status": status}


def _payload(name: str, findings: list[dict[str, Any]], states: tuple[str, int] = ("routes", 0)) -> dict[str, Any]:
    counts = {sev: sum(1 for row in findings if row["severity"] == sev) for sev in ("critical", "high", "medium", "low", "info")}
    return {
        "tenant": "Synthetic Tenant", "platform": "m365", "meta": {}, "run_name": name, "run_id": name, "collected_label": "label",
        "created_instant": None, "as_of": None, "findings": findings, "counts": counts, "risk": {"grade": "high", "score": 50},
        "route_evaluation": {"state": states[0], "route_count": states[1]}, "detection": None, "attack_paths": [],
    }


def test_unclassified_comparison_describes_only_the_difference_and_both_severity_directions() -> None:
    before = _payload("a", [_finding("A", "high"), _finding("B", "medium"), _finding("C", "high"), _finding("E", "low")])
    after = _payload("b", [_finding("A", "medium"), _finding("B", "high"), _finding("D", "low"), _finding("E", "low", "accepted")])

    result = _compare(before, after)

    assert result["classified"] is False and result["resolved"] == [] and result["added"] == []
    assert [row["id"] for row in result["absent_later"]] == ["C"] and [row["id"] for row in result["absent_earlier"]] == ["D"]
    moves = {row["id"]: (row["severity"], row["to_severity"]) for row in result["changed"]}
    assert moves == {"A": ("high", "medium"), "B": ("medium", "high")}, "both directions are listed"
    assert [(row["id"], row["status"], row["to_status"]) for row in result["status_changes"]] == [("E", "open", "accepted")]
    by_sev = {row["severity"]: row for row in result["rows"]}
    assert by_sev["high"]["moved_in"] == 1 and by_sev["high"]["moved_out"] == 1 and by_sev["high"]["absent_later"] == 1
    assert by_sev["medium"]["moved_in"] == 1 and by_sev["medium"]["moved_out"] == 1
    assert all(row["reconciles"] for row in result["rows"]), "one finding entering and another leaving a band still adds up"


@needs_node
def test_a_severity_that_became_unknown_is_neither_raised_nor_lowered(tmp_path: Path, three_runs: dict[str, Path]) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"], three_runs["after"]]))
    before = _payload("a", [_finding("A", "critical"), _finding("B", "unknown")])
    after = _payload("b", [_finding("A", "unknown"), _finding("B", "low")])
    bundle["compare"] = _roundtrip(_compare(before, after))

    text = _render(tmp_path, bundle, "compare")["view-compare"]

    assert "0 higher, 0 lower, 2 not comparable" in text
    assert "Raised" not in text and "Lowered" not in text and text.count("Not comparable") == 2


@needs_node
def test_unclassified_comparison_renders_no_resolved_or_closed_claim(tmp_path: Path, three_runs: dict[str, Path]) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"], three_runs["after"]]))
    before = _payload("a", [_finding("A", "high"), _finding("C", "high")])
    after = _payload("b", [_finding("A", "medium")])
    bundle["compare"] = _roundtrip(_compare(before, after))

    text = _render(tmp_path, bundle, "compare")["view-compare"]

    assert "Not classified" in text and "Absent from the later run" in text
    assert "Resolved" not in text and "closed" not in text
    assert "Raised" not in text and "Lowered" in text


def test_missing_later_inputs_are_not_reassessed_and_verified_resolutions_are_resolved(three_runs: dict[str, Path]) -> None:
    bundle = build_explorer_bundle([three_runs["before"], three_runs["after"]])
    compare = bundle["compare"]

    assert compare["classified"] is True and compare["blocked"] is None
    assert compare["resolved"], "findings whose collectors completed in the later run are resolved"
    gaps = compare["not_reassessed"]
    assert gaps and all(row["reason"].startswith("rule_collector_") and "did not run" in row["reason_text"] for row in gaps)
    assert not {row["id"] for row in gaps} & {row["id"] for row in compare["resolved"]}
    assert all(row["reconciles"] for row in compare["rows"])


def test_missing_baseline_inputs_are_newly_assessed_not_new(three_runs: dict[str, Path]) -> None:
    before = build_explorer_data(three_runs["before"])
    after = build_explorer_data(three_runs["after"])
    # The remediated run did not run directory_relationships, so it is the baseline that could not have raised the finding.
    result = _compare(after, before, _classify_pair(three_runs["after"], three_runs["before"]))

    assert result["newly_assessed"] and all("baseline run" in row["reason_text"] for row in result["newly_assessed"])
    assert not {row["id"] for row in result["newly_assessed"]} & {row["id"] for row in result["added"]}


def test_a_blocked_pair_gives_its_reason_and_resolves_nothing(three_runs: dict[str, Path], tmp_path: Path) -> None:
    tampered = tmp_path / "halcyon-after"
    shutil.copytree(three_runs["after"], tampered)
    manifest = tampered / "findings" / "findings.json"
    manifest.write_text(manifest.read_text(encoding="utf-8") + " ", encoding="utf-8")

    compare = build_explorer_bundle([three_runs["before"], tampered])["compare"]

    assert compare["blocked"] and "failed its bundle check, so no finding is called resolved" in compare["blocked"]["text"]
    assert compare["blocked"]["codes"] == ["bundle_integrity_mismatch"]
    assert compare["resolved"] == [] and compare["not_reassessed"]
    assert all(row["reason"].startswith("run_unverified:current") for row in compare["not_reassessed"])
    assert compare["b"]["verified"] is False and compare["a"]["verified"] is True


@needs_node
def test_three_runs_name_the_exact_pair_whichever_run_is_selected(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["after"], three_runs["before"], three_runs["latest"]]))
    names = [run["run_name"] for run in bundle["runs"]]
    assert names == ["halcyon-before", "halcyon-after", "halcyon-latest"]
    compare = bundle["compare"]
    assert (compare["a"]["run_id"], compare["b"]["run_id"]) == ("before", "latest")
    assert compare["a"]["verified"] and compare["b"]["verified"] and compare["dated"] is True

    middle = _render(tmp_path, bundle, "compare", run=names.index("halcyon-after"))
    ends = _render(tmp_path, bundle, "compare", run=names.index("halcyon-latest"))["view-compare"]

    text = middle["view-compare"]
    assert "before · created" in text and "latest · created" in text
    assert compare["a"]["label"] in text and compare["b"]["label"] in text
    assert text.count("Bundle check passed") == 2
    assert "The run open in the header (after) is not part of this comparison" in text
    assert "not part of this comparison" not in ends


def test_undated_runs_do_not_imply_a_chronology(three_runs: dict[str, Path], tmp_path: Path) -> None:
    undated = tmp_path / "halcyon-after"
    shutil.copytree(three_runs["after"], undated)
    manifest = json.loads((undated / "run-manifest.json").read_text(encoding="utf-8"))
    manifest.pop("created_utc")
    (undated / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    forward = build_explorer_bundle([undated, three_runs["before"]])
    backward = build_explorer_bundle([three_runs["before"], undated])

    assert [run["run_name"] for run in forward["runs"]] == ["halcyon-after", "halcyon-before"], "given order is kept"
    assert [run["run_name"] for run in backward["runs"]] == ["halcyon-before", "halcyon-after"]
    assert forward["compare"]["dated"] is False and backward["compare"]["dated"] is False
    assert forward["runs"][0]["collected_label"] == "Unknown date"


@needs_node
def test_undated_comparison_says_the_order_is_not_chronological(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"], three_runs["after"]]))
    bundle["compare"]["dated"] = False
    bundle["compare"]["a"]["created_instant"] = None

    text = _render(tmp_path, bundle, "compare")["view-compare"]

    assert "Order not dated" in text and "not a recorded chronology" in text
    assert "First listed run" in text and "Earlier run" not in text


def _comparison_run(root: Path, name: str, timestamp: str | None, findings: list[dict[str, Any]] | None = None) -> Path:
    run = root / name
    run.mkdir()
    (run / "run-manifest.json").write_text(json.dumps({
        "tenant_name": "Synthetic Tenant", "run_id": name, "created_utc": timestamp,
    }), encoding="utf-8")
    if findings is not None:
        (run / "reports").mkdir()
        (run / "reports" / "report-pack.json").write_text(json.dumps({"findings": findings}), encoding="utf-8")
    return run


@needs_node
def test_comparison_marks_each_legacy_run_without_hashes_unverified(tmp_path: Path) -> None:
    first = _comparison_run(tmp_path, "first", "2026-10-01T00:00:00Z", [])
    second = _comparison_run(tmp_path, "second", "2026-10-02T00:00:00Z", [])

    bundle = build_explorer_bundle([first, second])

    assert bundle["compare"]["classified"] is True
    for key in ("a", "b"):
        side = bundle["compare"][key]
        assert side["integrity"] == "absent" and side["verified"] is False and side["problem"] is None
    text = _render(tmp_path, bundle, "compare")["view-compare"]
    assert text.count("Bundle unverified (hash manifest absent)") == 2
    assert "Bundle check passed" not in text


def test_explorer_reuses_the_same_bundle_for_each_runs_projection_and_comparison(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from auditex import explorer
    from auditex.run_bundle import RunBundle

    first = _comparison_run(tmp_path, "first", "2026-10-01T00:00:00Z", [])
    second = _comparison_run(tmp_path, "second", "2026-10-02T00:00:00Z", [])
    created = []

    class MeasuredBundle(RunBundle):
        def __init__(self, run_dir: Path) -> None:
            super().__init__(run_dir)
            created.append(run_dir)

    monkeypatch.setattr(explorer, "RunBundle", MeasuredBundle)

    bundle = explorer.build_explorer_bundle([first, second])

    assert created == [first, second]
    assert (bundle["compare"]["a"]["run_id"], bundle["compare"]["b"]["run_id"]) == ("first", "second")


@needs_node
@pytest.mark.parametrize("location", ["default", "relocated", "conflicting-default"])
def test_complete_explorer_reads_insights_and_illustrative_sequences_from_the_admitted_pack(tmp_path: Path, location: str) -> None:
    run = _comparison_run(tmp_path, "pack", "2026-10-01T00:00:00Z")
    default = run / "reports" / "report-pack.json"
    destination = default if location == "default" else run / "custom" / "audit-pack.json"
    manifest_path = run / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if location != "default":
        manifest["report_pack_path"] = destination.relative_to(run).as_posix()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    if location == "conflicting-default":
        default.parent.mkdir()
        default.write_text(json.dumps({"summary": {"risk": {"grade": "clean", "score": 0}}, "findings": []}), encoding="utf-8")
    destination.parent.mkdir(exist_ok=True)
    pack = {
        "summary": {"risk": {"grade": "critical", "score": 97}},
        "findings": [{"id": "synthetic:critical", "title": "Critical synthetic finding", "severity": "critical"}],
        "detection_coverage": {"score": 100, "signals": [{"title": "Selected detection", "status": "on"}]},
        "baseline_alignment": {"frameworks": {"sample": {"title": "Selected framework", "controls": []}}},
        "attack_paths": [{"id": "synthetic:sequence", "severity": "critical", "chain": ["test_signal"]}],
    }
    destination.write_text(json.dumps(pack), encoding="utf-8")

    bundle = build_explorer_bundle(run)
    data = bundle["runs"][0]
    overview = _render(tmp_path, bundle, "overview")["view-overview"]

    assert data["risk"] == {"grade": "critical", "score": 97} and data["findings"][0]["id"] == "synthetic:critical"
    assert data["detection"]["signals"][0]["title"] == "Selected detection"
    assert data["baselines"]["frameworks"][0]["label"] == "Selected framework"
    assert [(path["id"], path["kind"]) for path in data["attack_paths"]] == [("synthetic:sequence", "sequence")]
    assert data["route_evaluation"]["route_count"] == 0
    assert "The related findings are not an evaluated route to admin control." in overview
    assert "The evaluated graph shows" not in overview


def test_explorer_refuses_an_unreadable_declared_report_pack(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from auditex.cli import main

    run = _comparison_run(tmp_path, "pack", "2026-10-01T00:00:00Z", [])
    manifest_path = run / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["report_pack_path"] = "reports/custom.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    (run / "reports" / "custom.json").write_text("{", encoding="utf-8")
    output = tmp_path / "explorer.html"

    assert main(["report", "explorer", str(run), "--output", str(output)]) == 2
    assert "the declared report pack is unreadable" in capsys.readouterr().err
    assert not output.exists()


@needs_node
def test_an_undated_middle_run_keeps_the_given_order_and_labels(tmp_path: Path) -> None:
    earliest = _comparison_run(tmp_path, "earliest", "2026-10-01T00:00:00Z")
    middle = _comparison_run(tmp_path, "middle", None)
    latest = _comparison_run(tmp_path, "latest", "2026-10-02T00:00:00Z")

    bundle = build_explorer_bundle([latest, middle, earliest])

    assert [run["run_id"] for run in bundle["runs"]] == ["latest", "middle", "earliest"]
    assert bundle["compare"]["dated"] is False
    text = _render(tmp_path, bundle, "compare")["view-compare"]
    assert "First listed run" in text and "Last listed run" in text and "not a recorded chronology" in text
    assert "Earlier run" not in text and "Later run" not in text


@pytest.mark.parametrize("renamed", [True, False])
def test_severity_movement_reconciles_for_matched_findings(tmp_path: Path, renamed: bool) -> None:
    current_id = "onedrive_posture:tenant:external_sharing_enabled"
    legacy_id = "onedrive_posture:legacy_site:external_sharing_enabled" if renamed else current_id
    finding = {"rule_id": "onedrive.external_sharing_enabled", "title": "OneDrive external sharing", "status": "open"}
    before = _comparison_run(tmp_path, "before", "2026-10-01T00:00:00Z", [{**finding, "id": legacy_id, "severity": "high"}])
    after = _comparison_run(tmp_path, "after", "2026-10-02T00:00:00Z", [{**finding, "id": current_id, "severity": "medium"}])

    comparison = build_explorer_bundle([before, after])["compare"]

    assert [(row["id"], row["severity"], row["to_severity"]) for row in comparison["changed"]] == [(current_id, "high", "medium")]
    assert comparison["absent_later"] == comparison["absent_earlier"] == []
    assert comparison["resolved"] == comparison["added"] == []
    rows = {row["severity"]: row for row in comparison["rows"]}
    assert (rows["high"]["before"], rows["high"]["moved_out"], rows["high"]["after"]) == (1, 1, 0)
    assert (rows["medium"]["before"], rows["medium"]["moved_in"], rows["medium"]["after"]) == (0, 1, 1)
    for row in rows.values():
        assert row["before"] - row["resolved"] - row["not_reassessed"] - row["moved_out"] + row["added"] + row["newly_assessed"] + row["moved_in"] == row["after"]
        assert row["reconciles"] is True


@needs_node
def test_a_consolidated_finding_keeps_the_unmatched_legacy_row_in_the_totals(tmp_path: Path) -> None:
    finding = {"rule_id": "onedrive.external_sharing_enabled", "title": "OneDrive external sharing"}
    before = _comparison_run(tmp_path, "before", "2026-10-01T00:00:00Z", [
        {**finding, "id": "onedrive_posture:legacy_a:external_sharing_enabled", "severity": "high"},
        {**finding, "id": "onedrive_posture:legacy_b:external_sharing_enabled", "severity": "low"},
    ])
    after = _comparison_run(tmp_path, "after", "2026-10-02T00:00:00Z", [
        {**finding, "id": "onedrive_posture:tenant:external_sharing_enabled", "severity": "medium"},
    ])

    bundle = build_explorer_bundle([before, after])
    comparison = bundle["compare"]

    assert [(row["severity"], row["to_severity"]) for row in comparison["changed"]] == [("high", "medium")]
    low = next(row for row in comparison["rows"] if row["severity"] == "low")
    assert (low["before"], low["other_absent_later"], low["resolved"], low["after"]) == (1, 1, 0, 0)
    assert "Other absent later" in _render(tmp_path, bundle, "compare")["view-compare"]


@needs_node
@pytest.mark.parametrize("source", ["empty", "missing", "unreadable"])
def test_comparison_distinguishes_an_empty_finding_register_from_missing_data(tmp_path: Path, source: str) -> None:
    finding = {"id": "synthetic:before", "title": "Before finding", "severity": "high"}
    before = _comparison_run(tmp_path, "before", "2026-10-01T00:00:00Z", [finding])
    after = _comparison_run(tmp_path, "after", "2026-10-02T00:00:00Z", [] if source == "empty" else None)
    if source == "unreadable":
        (after / "findings").mkdir()
        (after / "findings" / "findings.json").write_text("{", encoding="utf-8")

    bundle = build_explorer_bundle([before, after])
    comparison = bundle["compare"]
    text = _render(tmp_path, bundle, "compare")["view-compare"]

    assert bundle["runs"][1]["findings_source"] == source
    assert comparison["a"]["findings"] == 1
    if source == "empty":
        assert comparison["b"]["findings"] == 0 and comparison["rows"]
        assert "0 findings" in text and "Findings comparison unavailable" not in text
    else:
        assert comparison["b"]["findings"] is None and comparison["rows"] == []
        assert comparison["absent_later"] == comparison["resolved"] == []
        assert "Findings comparison unavailable" in text and f"the later run ({source})" in text
        assert "0 findings" not in text and "By severity" not in text


def test_a_lower_route_count_never_promises_a_closed_route() -> None:
    evaluated = lambda count: {"route_evaluation": {"state": "routes" if count else "evaluated_empty", "route_count": count}}  # noqa: E731
    note = _paths_note(evaluated(2), evaluated(1))
    assert "closed" not in note.replace("or that any was", "") or "does not show" in note
    assert "2 to 1" in note and "does not show which route was closed or that any was" in note

    partial = _paths_note(evaluated(2), {"route_evaluation": {"state": "not_evaluated", "route_count": 0}})
    assert "not comparable" in partial and "closed" not in partial


@needs_node
def test_compare_view_has_no_all_paths_closed_sentence(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"], three_runs["after"]]))
    bundle["compare"]["paths_before"], bundle["compare"]["paths_after"] = 3, 0
    bundle["compare"]["paths_note"] = "The number of evaluated routes went from 3 to 0. A count alone does not show which route was closed or that any was."

    text = _render(tmp_path, bundle, "compare")["view-compare"]

    assert "Every attack path is closed" not in text and "attack path closed" not in text
    assert "A count alone does not show" in text


def test_compare_markdown_tables_keep_the_id_and_name_each_before_after_field() -> None:
    script = (REPO_ROOT / "src" / "auditex" / "compare.py").read_text(encoding="utf-8")
    assert "| Severity now | Severity before | Status now | Status before | Finding | Rule |" in script
    assert "(ID {_md(ident)})" in script


# ----------------------------------------------------------------------------------------------- #212 sequences vs routes


def _sequence_path() -> dict[str, Any]:
    findings = [
        {"id": "f1", "rule_id": "identity.no_mfa", "category": "identity", "title": "Admins without MFA", "severity": "high", "status": "open"},
        {"id": "f2", "rule_id": "mail.forward", "category": "mail_flow", "title": "Mailbox forwarding", "severity": "medium", "status": "open"},
    ]
    paths = build_attack_paths(findings)
    assert paths and "hops" not in paths[0], "the category fallback records stages and no hops"
    return paths[0]


def test_a_stage_sequence_invents_no_account_destination_hop_or_fix() -> None:
    row = _attack_paths([_sequence_path()])[0]

    assert row["kind"] == "sequence"
    assert row["hops"] == [] and row["techniques"] == [] and row["break_index"] is None
    assert (row["source"], row["target"], row["foothold"], row["foothold_label"], row["fix"], row["fix_detail"]) == ("",) * 6
    assert [stage["finding_id"] for stage in row["stages"]] == ["f1", "f2"]
    assert "can reach" not in row["headline"] and "tier-0" not in row["headline"]


def test_a_sequence_is_not_an_admin_route_in_the_verdict() -> None:
    sequence = _attack_paths([_sequence_path()])
    counts = {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    verdict, _ = _verdict("critical", counts, [], sequence, _coverage(20, 20, 20), None, [], route_state="not_evaluated")
    assert "full control" not in verdict and "not an evaluated route to admin control" in verdict
    high, _ = _verdict("high", {**counts, "critical": 0, "high": 1}, [], sequence, _coverage(20, 20, 20), None, [], route_state="not_evaluated")
    assert "Routes to admin control were not evaluated." in high and "No route to admin control was found" not in high


# ----------------------------------------------------------------------------------------------- access answers


def _answers(declared: dict[str, Any], safety: dict[str, Any] | None = None) -> dict[str, tuple[str, str, str]]:
    return {row["q"]: (row["a"], row["status"], row["pill"]) for row in _assertions(declared, safety)}


def _declared(**values: Any) -> dict[str, Any]:
    return {"mode": "live", "read_only": True, "write_actions": False, "content_reads": False, "write_capable_scopes": [],
            "auth_scope_summary": {"total": 3}, "provider_assertions": {"raw_secret_capture": False}, **values}


def test_access_answers_pass_only_where_the_audit_log_bears_them_out() -> None:
    observed = {"observation_basis": "transport_audit_log", "observed_log_complete": True, "read_only": True,
                "write_actions": False, "content_reads": False, "no_content_reads": True, "refused_calls": 0}
    wrote, content, secrets = "Wrote to the tenant", "Read mail bodies or file contents", "Captured raw secrets"

    seen = _answers(_declared(), observed)
    assert seen[wrote] == seen[content] == ("No", "pass", "Observed")
    assert seen[secrets] == ("No", "not_assessed", "Declared"), "no log observes this one"
    for safety in ({}, {"observation_basis": "coverage_ledger_only", "write_actions": False}):
        alone = _answers(_declared(), safety)
        assert alone[wrote] == alone[content] == ("No", "not_assessed", "Declared")

    contradicted = _answers(_declared(), {**observed, "write_actions": True, "content_reads": True, "no_content_reads": False})
    assert contradicted[wrote] == contradicted[content] == ("Yes", "fail", "Check run")
    cut = _answers(_declared(), {**observed, "observed_log_complete": False, "read_only": False})
    assert cut[wrote] == ("No", "not_verified", "Audit log incomplete")


def test_an_empty_scope_list_is_an_answer_only_when_a_token_was_used() -> None:
    scopes = "Write-capable scopes held"
    assert _answers(_declared())[scopes] == ("None", "pass", "Verified")
    assert _answers(_declared(auth_scope_summary={"total": 0}))[scopes] == ("?", "not_verified", "Not recorded")
    assert _answers({"mode": "offline", "write_capable_scopes": []})[scopes] == ("?", "not_verified", "Not recorded")


@needs_node
def test_the_page_follows_the_call_ledger_when_it_contradicts_the_declaration(three_runs: dict[str, Path], tmp_path: Path) -> None:
    run = tmp_path / "ledger-copy"
    shutil.copytree(three_runs["before"], run)
    path = run / "api-inventory.json"
    inventory = json.loads(path.read_text(encoding="utf-8"))
    inventory["safety"].update(read_only=False, refused_calls=2)
    path.write_text(json.dumps(inventory), encoding="utf-8")

    refused = _roundtrip(build_explorer_bundle([run]))
    assert refused["runs"][0]["data_handling"]["read_only"] is False
    assert "2 calls refused before being sent" in _render(tmp_path, refused, "access")["view-access"]

    inventory["safety"].update(write_actions=True)
    path.write_text(json.dumps(inventory), encoding="utf-8")
    text = _render(tmp_path, _roundtrip(build_explorer_bundle([run])), "access")
    assert "Wrote to the tenant" in text["ax-guarantees"] and "Wrote nothing" not in text["ax-guarantees"]


@needs_node
def test_the_read_methods_name_the_two_reads_that_use_post(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    bundle["runs"][0]["mode"] = "live"
    text = _render(tmp_path, bundle, "access")["view-access"]
    assert "/$batch" in text and "Power Platform tenant settings" in text


@needs_node
def test_an_empty_findings_page_states_what_was_verified_not_what_ran(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    bundle["runs"][0].update(findings=[], coverage={"verified": 2, "not_verified": 2, "not_selected": 0, "all": 4, "selected": 4})
    text = _render(tmp_path, bundle, "findings")["view-findings"]
    assert "2 of 4 selected collectors verified" in text and "collectors ran" not in text


def _collector(name: str, status: str) -> dict[str, str]:
    return {"collector": name, "status": status, "reason": "Missing permission"}


def test_route_evaluation_distinguishes_unevaluated_partial_and_evaluated_empty() -> None:
    graph = {"node_count": 10, "edge_count": 9}
    names = ("identity", "app_consent", "app_credentials", "directory_relationships", "identity_governance", "auth_methods")
    full = [_collector(n, "verified") for n in names]
    skipped = [*full[:-1], _collector("auth_methods", "not_selected")]
    partial = [*full[:-1], _collector("auth_methods", "not_verified")]

    assert _route_evaluation([], skipped, graph)["state"] == "not_evaluated"
    assert _route_evaluation([], full, {})["state"] == "not_evaluated", "an empty graph evaluated nothing"
    assert _route_evaluation([], partial, graph)["state"] == "partial"
    assert _route_evaluation([], full, graph)["state"] == "evaluated_empty"
    sequence = _attack_paths([_sequence_path()])
    assert _route_evaluation(sequence, skipped, graph)["state"] == "not_evaluated", "a sequence is never a route"
    assert _route_evaluation(sequence, skipped, graph)["sequence_count"] == 1


@needs_node
@pytest.mark.parametrize(
    ("state", "heading", "absent"),
    [
        ("not_evaluated", "Routes to tier-0 control were not evaluated", "No route to tier-0 control found"),
        ("partial", "Routes to tier-0 control were only partly evaluated", "No route to tier-0 control found"),
        ("evaluated_empty", "No route to tier-0 control found in the evaluated graph", "were not evaluated"),
    ],
)
def test_each_empty_graph_state_has_its_own_heading_and_explanation(
    three_runs: dict[str, Path], tmp_path: Path, state: str, heading: str, absent: str
) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    run = bundle["runs"][0]
    run["attack_paths"] = []
    run["route_evaluation"] = {"state": state, "reason": "identity could not be verified (missing permission), so routes were not evaluated.", "route_count": 0, "sequence_count": 0, "nodes": 10, "edges": 9}

    text = _render(tmp_path, bundle, "paths")["view-paths"]

    assert heading in text and absent not in text
    expected = {"not_evaluated": "Not evaluated", "partial": "Partially checked", "evaluated_empty": "Evaluated, none found"}[state]
    assert expected in text


@needs_node
def test_a_sequence_view_shows_related_findings_without_endpoints_or_fixes(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    run = bundle["runs"][0]
    run["attack_paths"] = _attack_paths([_sequence_path()])
    run["route_evaluation"] = {"state": "not_evaluated", "reason": "The collectors that feed the privilege graph did not all run.", "route_count": 0, "sequence_count": 1, "nodes": 0, "edges": 0}

    text = _render(tmp_path, bundle, "paths")["view-paths"]

    assert "Related findings" in text and "illustrative" in text.lower() and "Admins without MFA" in text
    for invented in ("Foothold", "Break it", "Recorded break point", "Ordinary user", "Ordinary user can reach", "T1098", "Hop 1"):
        assert invented not in text, invented
    assert "Routes to tier-0 control were not evaluated" in text


def _route(breakpoints: list[dict[str, str]]) -> dict[str, Any]:
    ref = {"artifact_path": "normalized/roles.json", "record_key": "role:1", "collector": "directory_roles"}
    return {
        "id": "route-1", "severity": "critical", "foothold": "ordinary_user", "source": "Alice", "target": "Global Administrator",
        "summary": "Alice reaches Global Administrator",
        "hops": [
            {"from": "Alice", "to": "Ops group", "edge": "member_of", "technique": "T1098", "evidence_ref": {**ref, "record_key": "member:1"}},
            {"from": "Ops group", "to": "Global Administrator", "edge": "has_role", "technique": "T1098.003", "evidence_ref": ref},
        ],
        "breakpoints": breakpoints,
    }


def test_a_route_with_a_recorded_breakpoint_names_the_hop_and_its_evidence() -> None:
    row = _attack_paths([_route([{"from": "Ops group", "to": "Global Administrator", "edge": "has_role"}])])[0]

    assert row["kind"] == "route" and row["break_index"] == 1
    assert row["fix"] == "Remove Ops group from Global Administrator"
    assert "hop 2 (Ops group has role Global Administrator)" in row["fix_detail"]
    assert "normalized/roles.json#role:1" in row["fix_detail"]


def test_a_route_without_a_breakpoint_promises_no_single_change() -> None:
    row = _attack_paths([_route([])])[0]

    assert row["fix"] == "" and row["break_index"] is None
    assert row["fix_detail"] == "No single break point is recorded for this route, so the run does not show that one change closes it."
    assert row["also"] == []


@needs_node
def test_every_foothold_is_counted_and_a_cut_shortened_list_of_names_says_so(three_runs: dict[str, Path], tmp_path: Path) -> None:
    names = [f"user{index}@example.com" for index in range(10)]
    path = {**_route([{"from": "Ops group", "to": "Global Administrator", "edge": "has_role"}]), "foothold_count": 300, "also_reachable_from": names}
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    bundle["runs"][0]["attack_paths"] = _attack_paths([path])

    text = _render(tmp_path, bundle, "paths")["view-paths"]

    assert "Footholds 300 accounts or apps" in text
    assert "user9@example.com and 289 more." in text


@needs_node
def test_routes_that_share_a_break_point_are_not_said_to_lack_one(three_runs: dict[str, Path], tmp_path: Path) -> None:
    cut = [{"from": "Ops group", "to": "Global Administrator", "edge": "has_role"}]
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    run = bundle["runs"][0]
    run["attack_paths"] = _attack_paths([{**_route(cut), "id": "one"}, {**_route(cut), "id": "two"}])
    text = _render(tmp_path, bundle, "paths")["view-paths"]
    assert "Recorded break points 1 covers 2 of 2 listed routes" in text and "without a recorded" not in text

    run["attack_paths"] += _attack_paths([{**_route([]), "id": "three"}])
    text = _render(tmp_path, bundle, "paths")["view-paths"]
    assert "Recorded break points 1 covers 2 of 3 listed routes; 1 without a recorded single break point" in text


@needs_node
def test_routes_that_are_not_listed_are_counted(three_runs: dict[str, Path], tmp_path: Path) -> None:
    row = _attack_paths([_route([])])
    evaluation = _route_evaluation(row, [], {"node_count": 4, "edge_count": 3, "routes_found": 14, "path_count": 1})
    assert evaluation["route_count"] == 14 and evaluation["listed_count"] == 1
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    bundle["runs"][0].update(attack_paths=row, route_evaluation=evaluation)
    text = _render(tmp_path, bundle, "paths")["view-paths"]
    assert "14 evaluated routes to tier-0 control, 1 listed" in text and "13 further routes to tier-0 control were found" in text


@needs_node
def test_a_route_without_a_breakpoint_renders_no_closing_promise(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle([three_runs["before"]]))
    run = bundle["runs"][0]
    run["attack_paths"] = _attack_paths([_route([])])
    run["route_evaluation"] = {"state": "routes", "reason": "", "route_count": 1, "sequence_count": 0, "nodes": 4, "edges": 3}

    text = _render(tmp_path, bundle, "paths")["view-paths"]

    assert "No single break point recorded" in text
    assert "one change closes this path" not in text and "Closes the only foothold" not in text


# ----------------------------------------------------------------------------------------------- #216 identity, dates, freshness


def test_equivalent_timestamps_with_different_offsets_show_one_utc_instant() -> None:
    assert _collected_label("2026-10-03T10:00:00+02:00") == _collected_label("2026-10-03T08:00:00Z") == "3 Oct 2026, 08:00 UTC"
    assert _instant("2026-10-03T10:00:00+02:00") == _instant("2026-10-03T08:00:00Z")
    assert _collected_label("2026-10-03T08:00:00+00:00") == "3 Oct 2026, 08:00 UTC"


def test_an_unknown_time_base_stays_explicit() -> None:
    assert _collected_label("2026-10-03T08:00:00") == "3 Oct 2026, 08:00 (time zone not recorded)"
    assert _instant("2026-10-03T08:00:00") is None
    assert _collected_label("2026-10-03") == "3 Oct 2026"
    assert _collected_label("") == "Unknown date" and _collected_label("not a time") == "not a time"


def test_bundle_orders_runs_by_instant_not_by_text(three_runs: dict[str, Path], tmp_path: Path) -> None:
    early, late = tmp_path / "halcyon-early", tmp_path / "halcyon-late"
    for target, source, stamp in ((early, "before", "2026-10-03T10:00:00+14:00"), (late, "after", "2026-10-03T00:00:00-12:00")):
        shutil.copytree(three_runs[source], target)
        manifest = json.loads((target / "run-manifest.json").read_text(encoding="utf-8"))
        manifest["created_utc"] = stamp
        (target / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    bundle = build_explorer_bundle([late, early])

    # By text "…-12:00" sorts before "…+14:00"; by instant 2026-10-02T20:00Z precedes 2026-10-03T12:00Z.
    assert [run["run_name"] for run in bundle["runs"]] == ["halcyon-early", "halcyon-late"]
    assert bundle["runs"][0]["created_instant"] == "2026-10-02T20:00:00Z"


def test_bundle_sorts_subsecond_instants_in_both_input_orders(tmp_path: Path) -> None:
    first = _comparison_run(tmp_path, "z-first", "2026-10-03T09:00:00+01:00")
    second = _comparison_run(tmp_path, "a-second", "2026-10-03T08:00:00.5Z")

    for order in ([first, second], [second, first]):
        bundle = build_explorer_bundle(order)
        assert [run["run_id"] for run in bundle["runs"]] == ["z-first", "a-second"]
        assert bundle["runs"][bundle["default_run"]]["run_id"] == order[0].name
        assert bundle["compare"]["dated"] is True


@needs_node
def test_renamed_folder_keeps_the_recorded_run_id_and_each_date_names_its_role(three_runs: dict[str, Path], tmp_path: Path) -> None:
    renamed = tmp_path / "renamed-by-the-operator"
    shutil.copytree(three_runs["before"], renamed)
    manifest = json.loads((renamed / "run-manifest.json").read_text(encoding="utf-8"))
    manifest["as_of"] = "2026-10-03T00:00:00Z"
    manifest["created_utc"] = "2026-12-01T10:00:00+02:00"
    (renamed / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    data = build_explorer_data(renamed)
    roles = {row["role"]: row for row in data["dates"]}

    assert data["run_id"] == "before" and data["run_name"] == "renamed-by-the-operator"
    assert roles["evidence_as_of"]["value"] == "3 Oct 2026, 00:00 UTC"
    assert roles["run_created"]["value"] == "1 Dec 2026, 08:00 UTC"
    assert roles["source_collected"]["value"].startswith("Not recorded") and roles["evaluated"]["recorded"] is True
    assert roles["evidence_as_of"]["value"] != roles["run_created"]["value"], "replay evidence date is kept apart from creation"

    bundle = _roundtrip({"format": "auditex-explorer", "runs": [data], "default_run": 0, "compare": None, "risk_bands": []})
    shown = _render(tmp_path, bundle, "overview")
    overview = shown["view-overview"]
    for text in ("Run ID before", "Folder renamed-by-the-operator", "Evidence as of 3 Oct 2026, 00:00 UTC", "Run created 1 Dec 2026, 08:00 UTC",
                 "Source collected Not recorded", "Evaluated as of 3 Oct 2026, 00:00 UTC"):
        assert text in overview, text
    assert "Run ID before" in shown["ax-nav-meta"] and "Folder renamed-by-the-operator" in shown["ax-nav-meta"]


def test_run_without_recorded_dates_says_so(three_runs: dict[str, Path], tmp_path: Path) -> None:
    bare = tmp_path / "halcyon-bare"
    shutil.copytree(three_runs["before"], bare)
    manifest = json.loads((bare / "run-manifest.json").read_text(encoding="utf-8"))
    for key in ("created_utc", "run_id", "as_of"):
        manifest.pop(key, None)
    (bare / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    data = build_explorer_data(bare)

    assert {row["role"]: row["value"] for row in data["dates"]} == {
        "evidence_as_of": "Not recorded", "run_created": "Not recorded", "source_collected": "Not recorded: replayed from a saved sample", "evaluated": "Not recorded separately",
    }
    assert data["run_id"] is None and data["created_instant"] is None


def _accepted(expires: str | None) -> dict[str, Any]:
    waiver = {"owner": "Owner", "reason": "Business need"}
    if expires:
        waiver["expires_on"] = expires
    return {"status": "accepted", "waiver": waiver}


def test_an_expired_acceptance_stays_a_recorded_acceptance_with_its_expiry() -> None:
    from datetime import date

    row = _acceptance(_accepted("2026-09-01"), date(2026, 10, 3), "evidence date")

    assert row is not None and row["state"] == "expired" and row["expires_on"] == "2026-09-01"
    assert row["text"].startswith("Recorded acceptance by Owner; expiry 2026-09-01, passed by the evidence date (2026-10-03)")
    assert "reason: Business need." in row["text"]
    assert "valid" not in row["text"].replace("Auditex does not confirm it is still current", "")


def test_no_current_validity_claim_appears_without_a_basis() -> None:
    from datetime import date

    unjudged = _acceptance(_accepted("2026-09-01"), None, "")
    assert unjudged is not None and unjudged["state"] == "undetermined" and unjudged["basis"] == ""
    assert "the run records no date to judge it against" in unjudged["text"]
    open_ended = _acceptance(_accepted(None), date(2026, 10, 3), "evidence date")
    assert open_ended is not None and open_ended["state"] == "no_expiry" and "no expiry recorded" in open_ended["text"]
    live = _acceptance(_accepted("2999-01-01"), date(2026, 10, 3), "run creation date")
    assert live is not None and live["state"] == "not_expired" and "not passed by the run creation date" in live["text"]
    assert _acceptance({"status": "open"}, date(2026, 10, 3), "evidence date") is None
    for row in (unjudged, open_ended, live):
        assert "Auditex does not confirm it is still current" in row["text"]


@pytest.fixture
def waived_run(three_runs: dict[str, Path], tmp_path: Path) -> Path:
    run = tmp_path / "halcyon-waived"
    shutil.copytree(three_runs["before"], run)
    findings = json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))
    findings[0].update(status="accepted_risk", waiver={"owner": "Owner", "reason": "Known", "expires_on": "2026-09-01"})
    _write_findings(run, findings)
    manifest = json.loads((run / "run-manifest.json").read_text(encoding="utf-8"))
    manifest["as_of"] = "2026-10-03T00:00:00Z"
    (run / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return run


def test_acceptance_reaches_the_payload(waived_run: Path) -> None:
    data = build_explorer_data(waived_run)
    accepted = [row for row in data["findings"] if row["status"] == "accepted"]

    assert len(accepted) == 1 and accepted[0]["acceptance"]["state"] == "expired"
    assert all(row["acceptance"] is None for row in data["findings"] if row["status"] != "accepted")


@needs_node
def test_only_the_expired_acceptance_card_renders_the_acceptance_text(waived_run: Path, tmp_path: Path) -> None:
    bundle = _roundtrip(build_explorer_bundle(waived_run))
    result = _run_js(tmp_path, bundle, """
        const a = boot({ bundle, script, view: 'findings' });
        const root = a.get('view-findings');
        const rows = JSON.parse(bundle).runs[0].findings;
        const accepted = rows.find((row) => row.status === 'accepted');
        const sibling = rows.find((row) => row.status === 'open');
        let more;
        while ((more = a.button(root, 'Show '))) a.click(more);
        const choose = (row) => {
          const card = root.querySelectorAll('.ax-card').find((candidate) => candidate.getAttribute('data-fid') === row.id);
          a.click(card.querySelector('.ax-card-btn'));
          return a.text(root.querySelector('.ax-detail'));
        };
        return { accepted: choose(accepted), sibling: choose(sibling), siblingTitle: sibling.title };
    """)

    assert "Recorded acceptance by Owner" in result["accepted"]
    assert "expiry 2026-09-01, passed by the evidence date (2026-10-03)" in result["accepted"]
    assert result["siblingTitle"] in result["sibling"]
    assert "Recorded acceptance" not in result["sibling"] and "2026-09-01" not in result["sibling"]


def test_ce_plus_without_an_age_reference_reports_freshness_as_undetermined() -> None:
    from auditex.report_ce_plus import _ce_plus_quality_lines

    undated = {"run": {"as_of": None, "evidence_age_days": None}, "requirements": [], "evidence_quality": {}}
    fresh = {"run": {"as_of": "2026-11-02", "evidence_age_days": 3}, "requirements": [], "evidence_quality": {}}
    stale = {
        "run": {"as_of": "2026-11-20", "evidence_age_days": 19},
        "requirements": [{"evidence_flags": ["stale"]}], "evidence_quality": {},
    }

    assert dict(_ce_plus_quality_lines(undated))["Stale evidence"] == "undetermined: no age reference date was given"
    assert dict(_ce_plus_quality_lines(fresh))["Stale evidence"] == "none"
    assert dict(_ce_plus_quality_lines(stale))["Stale evidence"] == "1 requirement; 19 days old on 2026-11-20"
    assert dict(_ce_plus_quality_lines(undated))["Missing evidence"] == "none", "other flags keep their wording"


def test_nothing_in_the_page_text_copies_the_folder_as_a_run_id() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert "['Run ID', r.run_name" not in script
    assert "(run.run_id || run.run_name) + ' · created '" in script


def test_a_read_that_this_version_never_makes_leaves_the_run_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Five listings of ``ediscovery`` belonged to the CLI for Microsoft 365. The rest of the collector is read, so its row
    says collected, and only this notice tells a reader who does not open the Access page. A skip that says nothing about
    the collector (no DLP licence) is no reason for it."""
    from graph_fakes import FakeGraph, run_collectors

    fake = FakeGraph(lists={"/users": [], "/security/cases/ediscoveryCases": []}, objects={})
    _, run_dir = run_collectors(monkeypatch, tmp_path, fake, "ediscovery,identity")
    run = build_explorer_data(run_dir)

    assert {row["collector"]: row["status"] for row in run["collectors"] if row["status"] != "not_selected"} == {
        "ediscovery": "verified", "identity": "verified"}
    (notice,) = [banner for banner in run["banners"] if banner["title"].startswith("Partial run")]
    assert notice["title"] == "Partial run · 1 of 2 selected collectors not read in full"

    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    for gap in manifest["coverage_gaps"]:
        for section in gap.get("section_gaps") or []:
            section["reason"] = "dlp_licence_not_detected"
    (run_dir / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert not [banner for banner in build_explorer_data(run_dir)["banners"] if banner["title"].startswith("Partial run")]
