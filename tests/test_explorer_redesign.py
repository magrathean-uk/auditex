from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import re
import shutil
import tomllib
from datetime import UTC
from importlib import resources
from pathlib import Path

import pytest

from auditex.cli import main as auditex_main
from auditex.demo import DEMO_AS_OF, DemoOptions, run_demo
from auditex.explorer import (
    ExplorerCompareError,
    build_explorer_bundle,
    build_explorer_data,
    render_explorer_html,
    write_explorer,
)
from azure_tenant_audit.cli import run_offline

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "demo_tenant"
KNOWN_BAD = REPO_ROOT / "examples" / "sample_audit_bundle" / "known_bad_result.json"
VIEWS = ("overview", "findings", "paths", "detection", "baselines", "access", "compare")
HTML_SINKS = re.compile(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function")


@pytest.fixture(scope="module")
def halcyon_runs(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    root = tmp_path_factory.mktemp("halcyon")
    assert run_offline(DEMO_DIR / "demo_tenant.json", root, "halcyon", "before", as_of=DEMO_AS_OF) == 0
    assert run_offline(DEMO_DIR / "demo_tenant_remediated.json", root, "halcyon", "after", as_of=DEMO_AS_OF) == 0
    return root / "halcyon-before", root / "halcyon-after"


@pytest.fixture(scope="module")
def known_bad_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("known-bad")
    assert run_offline(KNOWN_BAD, root, "demo", "kb") == 0
    return root / "demo-kb"


def _embedded(page: str) -> dict:
    return json.loads(page.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0])


def _inline_script(page: str) -> str:
    match = re.search(r"<script>(.*?)</script>", page, re.S)
    assert match, "one executable inline script"
    return match.group(1)


def test_page_has_no_remote_urls_or_html_sinks(halcyon_runs: tuple[Path, Path]) -> None:
    page = render_explorer_html(build_explorer_bundle(list(halcyon_runs)))

    assert not re.search(r"https?://", page, re.I), "no http(s) URL anywhere in the page"
    assert not HTML_SINKS.search(page), "tenant strings must never reach an HTML parser"
    assert "fetch(" not in page and "XMLHttpRequest" not in page and "@import" not in page
    assert "support.js" not in page
    for source in re.findall(r"src:url\(([^)]*)\)", page):
        assert source.startswith("data:font/woff2;base64,"), "fonts are embedded, never fetched"
    assert page.count("<script") == 2, "only the JSON data block and the one inline script"


def test_csp_pins_the_inline_script_hash(halcyon_runs: tuple[Path, Path]) -> None:
    page = render_explorer_html(build_explorer_bundle(halcyon_runs[0]))
    script = _inline_script(page)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page)

    assert csp, "CSP meta tag present"
    policy = csp.group(1).replace("&#x27;", "'")
    assert "default-src 'none'" in policy
    assert f"script-src 'sha256-{digest}'" in policy
    assert "style-src 'unsafe-inline'" in policy and "img-src data:" in policy
    assert 'src="data:image/png;base64,' in page, "logo is inlined as a data URI"


def test_output_is_deterministic(halcyon_runs: tuple[Path, Path], tmp_path: Path) -> None:
    first = write_explorer(list(halcyon_runs), tmp_path / "a.html").read_bytes()
    second = write_explorer(list(halcyon_runs), tmp_path / "b.html").read_bytes()

    assert first == second
    assert hashlib.sha256(first).hexdigest() == hashlib.sha256(second).hexdigest()


def test_embedded_json_round_trips(halcyon_runs: tuple[Path, Path]) -> None:
    bundle = build_explorer_bundle(list(halcyon_runs))
    page = render_explorer_html(bundle)

    assert _embedded(page) == json.loads(json.dumps(bundle, default=str))


def test_script_breakout_comment_and_url_escaping(known_bad_run: Path) -> None:
    data = build_explorer_data(known_bad_run)
    data["findings"][0]["title"] = "</script><script>alert(1)</script><!-- http://evil.example/x"
    data["meta"]["display_name"] = "</title><script>alert(2)</script> https://evil.example"

    page = render_explorer_html(data)

    assert "</script><script>alert(1)" not in page
    assert "</title><script>alert(2)" not in page
    assert "<!--" not in page.split('<script id="data"', 1)[1].split("</script>", 1)[0]
    assert not re.search(r"https?://", page)
    assert _embedded(page)["runs"][0]["findings"][0]["title"].endswith("<!-- http://evil.example/x")


def test_every_view_and_landmark_is_present(known_bad_run: Path) -> None:
    page = render_explorer_html(build_explorer_data(known_bad_run))

    for view in VIEWS:
        assert f'data-view="{view}"' in page
        assert f'id="view-{view}"' in page
    for landmark in ('<header class="ax-header">', '<nav aria-label="Explorer sections"', '<main id="ax-main" tabindex="-1"', 'class="ax-skip" href="#ax-main"'):
        assert landmark in page
    assert "prefers-reduced-motion" in page and "prefers-color-scheme: dark" in page and "@media print" in page


def test_compare_embeds_two_runs_oldest_first(halcyon_runs: tuple[Path, Path]) -> None:
    before, after = halcyon_runs
    bundle = build_explorer_bundle([after, before])

    assert [run["run_name"] for run in bundle["runs"]] == ["halcyon-before", "halcyon-after"]
    assert bundle["default_run"] == 1, "the first run passed is the run shown on open"
    compare = bundle["compare"]
    assert compare["a"]["run_name"] == "halcyon-before" and compare["b"]["run_name"] == "halcyon-after"
    assert compare["a"]["grade"] == "critical" and compare["b"]["grade"] != "critical"
    assert compare["a"]["score"] > compare["b"]["score"]
    # A finding the later run could not reassess is not resolved: only the verified resolutions are counted as resolved.
    assert len(compare["resolved"]) + len(compare["not_reassessed"]) == compare["a"]["findings"] - compare["b"]["findings"]
    assert compare["not_reassessed"] and all(row["reason"] and row["reason_text"] for row in compare["not_reassessed"])
    assert compare["added"] == []
    assert compare["paths_before"] > compare["paths_after"]


def test_compare_refuses_cross_tenant(halcyon_runs: tuple[Path, Path], known_bad_run: Path, tmp_path: Path, capsys) -> None:
    with pytest.raises(ExplorerCompareError):
        build_explorer_bundle([halcyon_runs[0], known_bad_run])

    rc = auditex_main(["report", "explorer", str(halcyon_runs[0]), "--compare", str(known_bad_run), "--output", str(tmp_path / "x.html")])

    assert rc == 2
    assert "different tenants" in capsys.readouterr().err
    assert not (tmp_path / "x.html").exists()


def test_cli_compare_writes_both_runs(halcyon_runs: tuple[Path, Path], tmp_path: Path) -> None:
    out = tmp_path / "page.html"

    rc = auditex_main(["report", "explorer", str(halcyon_runs[1]), "--compare", str(halcyon_runs[0]), "--output", str(out)])

    assert rc == 0
    data = _embedded(out.read_text(encoding="utf-8"))
    assert len(data["runs"]) == 2 and data["compare"] is not None


def test_demo_explorer_embeds_before_and_after(tmp_path: Path) -> None:
    assert run_demo(DemoOptions(out_dir=tmp_path / "demo", pause=False, stream=io.StringIO())) == 0

    data = _embedded((tmp_path / "demo" / "explorer.html").read_text(encoding="utf-8"))

    assert [run["run_name"] for run in data["runs"]] == ["halcyon-demo", "halcyon-after-fixes"]
    assert data["runs"][data["default_run"]]["run_name"] == "halcyon-demo"
    assert data["compare"]["a"]["grade"] == "critical"
    # The demo judges its devices as of the day the fictional snapshot was taken (DEMO_AS_OF), so the endpoint rules
    # (stale sync, operating-system end of life) read the same on every run and the scores do not drift with the clock.
    # The twin excludes its emergency access group from the MFA and legacy-authentication policies, and the demo does not
    # list that group with --break-glass-accounts, so both verdicts read "with exclusions" (a medium finding each).
    assert data["compare"]["a"]["score"] == 97 and data["compare"]["b"]["score"] == 65


def test_run_payload_maps_views(halcyon_runs: tuple[Path, Path]) -> None:
    run = build_explorer_data(halcyon_runs[0])

    assert run["meta"]["display_name"] == "Halcyon Freight Ltd"
    assert run["meta"]["domain"] == "halcyonfreight.example" and run["meta"]["users"]
    assert [row["n"] for row in run["findings"][:2]] == ["F-001", "F-002"]
    severities = [row["severity"] for row in run["findings"]]
    order = ["critical", "high", "medium", "low", "info"]
    assert severities == sorted(severities, key=order.index)
    path = run["attack_paths"][0]
    assert path["hops"] and path["break_index"] is not None and path["fix"]
    assert all(hop["rel"] and hop["technique_name"] for hop in path["hops"])
    hop = path["hops"][path["break_index"]]["evidence"]
    assert f"{hop['artifact']}#{hop['key']}" in run["evidence"], "break-it hop evidence is embedded"
    assert run["detection"]["signals"] and all(signal["detail"] for signal in run["detection"]["signals"])
    assert {row["status"] for row in run["detection"]["signals"]} <= {"on", "off", "unknown"}
    assert run["baselines"]["frameworks"] and run["baselines"]["secure"]["rows"]
    # The demo replays a subset of the collectors; the rest are listed as not selected. Its retired one keeps a row and is not counted.
    counted = [row for row in run["collectors"] if row["collector"] != "exchange"]
    assert len(counted) == len(run["collectors"]) - 1
    assert run["coverage"]["verified"] == run["coverage"]["selected"] < run["coverage"]["all"] == len(counted)
    # An offline replay used no token and observed no call: its answers are declarations, never passes.
    assert {assertion["pill"] for assertion in run["assertions"]} == {"Declared", "Not recorded"}
    assert not any(assertion["status"] in {"pass", "fail"} for assertion in run["assertions"])
    assert run["banners"][0]["kind"] == "synthetic"


def test_unverified_collectors_are_never_pass_or_fail(halcyon_runs: tuple[Path, Path], tmp_path: Path) -> None:
    run_dir = tmp_path / "partial"
    shutil.copytree(halcyon_runs[0], run_dir)
    ledger_path = run_dir / "normalized" / "coverage_ledger.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    for row in ledger["records"]:
        if row["collector"] == "exchange_policy":
            row["coverage_status"] = "blocked_permission"
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")
    capability_path = run_dir / "normalized" / "capability_matrix.json"
    capability = json.loads(capability_path.read_text(encoding="utf-8"))
    for row in capability["records"]:
        if row["collector"] == "exchange_policy":
            row["blocker_kind"] = "local_tool"
    capability_path.write_text(json.dumps(capability), encoding="utf-8")

    run = build_explorer_data(run_dir)

    row = next(item for item in run["collectors"] if item["collector"] == "exchange_policy")
    assert row["status"] == "not_verified" and row["reason"] == "No Exchange Online session"
    assert run["coverage"]["not_verified"] == 1
    assert any(banner["kind"] == "partial" and "not verified" in banner["title"] for banner in run["banners"])


def test_scales_to_empty_and_large_runs(known_bad_run: Path) -> None:
    base = build_explorer_data(known_bad_run)
    empty = copy.deepcopy(base)
    empty["findings"], empty["attack_paths"], empty["evidence"] = [], [], {}
    page = render_explorer_html(empty)
    assert _embedded(page)["runs"][0]["findings"] == []

    large = copy.deepcopy(base)
    template = base["findings"][0]
    large["findings"] = [dict(template, id=f"bulk:{index}", n=f"F-{index + 1:03d}") for index in range(500)]
    path = {
        "id": "p", "severity": "high", "summary": "s", "source": "a", "target": "b", "foothold": "guest", "foothold_label": "Guest",
        "techniques": [], "hops": [], "break_index": None, "fix": "", "fix_detail": "", "also": [], "finding_id": "",
    }
    large["attack_paths"] = [dict(path, id=f"path-{index}") for index in range(50)]
    data = _embedded(render_explorer_html(large))["runs"][0]
    assert len(data["findings"]) == 500 and len(data["attack_paths"]) == 50


def test_explorer_assets_ship_as_package_data() -> None:
    assets = resources.files("auditex").joinpath("explorer_assets")
    for name in ("explorer.html", "explorer.css", "explorer.js"):
        assert assets.joinpath(name).read_text(encoding="utf-8").strip(), name
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = pyproject["tool"]["setuptools"]["package-data"]["auditex"]
    for name in ("explorer.html", "explorer.css", "explorer.js"):
        assert any(Path(name).match(Path(pattern).name) and pattern.startswith("explorer_assets/") for pattern in patterns), name


def test_the_demo_judges_its_devices_as_of_the_snapshot_date_not_today(tmp_path: Path) -> None:
    from datetime import datetime

    stream = io.StringIO()
    options = DemoOptions(out_dir=tmp_path / "demo", pause=False, html=False, stream=stream)
    assert run_demo(options) == 0
    assert "judged as of 3 October 2026" in stream.getvalue()
    findings = json.loads((tmp_path / "demo" / "runs" / "halcyon-demo" / "findings" / "findings.json").read_text(encoding="utf-8"))
    by_rule: dict[str, set[str]] = {}
    for item in findings:
        by_rule.setdefault(item["rule_id"], set()).add(item["affected_objects"][0])
    # Eight of the ten demo devices synced within 14 days of the snapshot; only the April one is stale.
    assert by_rule["intune.device_stale_sync"] == {"HFL-LT-019"}
    assert by_rule["intune.device_encryption_off"] == {"HFL-LT-007", "HFL-LT-011", "HFL-IPH-022"}
    # Windows 10 22H2 and the iPhone on iOS 17, which Apple patches for iPads only; the 23H2 devices depend on the edition until November.
    assert by_rule["intune.device_os_end_of_life"] == {"HFL-LT-007", "HFL-IPH-022"}
    assert DEMO_AS_OF == datetime(2026, 10, 3, 12, 0, tzinfo=UTC)

    # A caller can pin another day; the same fixture is judged as of that day.
    later = DemoOptions(out_dir=tmp_path / "later", pause=False, html=False, stream=io.StringIO(), as_of=datetime(2026, 12, 1, tzinfo=UTC))
    assert run_demo(later) == 0
    later_findings = json.loads((tmp_path / "later" / "runs" / "halcyon-demo" / "findings" / "findings.json").read_text(encoding="utf-8"))
    later_rules = {item["rule_id"]: {x["affected_objects"][0] for x in later_findings if x["rule_id"] == item["rule_id"]} for item in later_findings}
    assert {"HFL-LT-011", "HFL-LT-019"} <= later_rules["intune.device_os_end_of_life"], "Windows 11 23H2 Enterprise ended 2026-11-10"
    assert len(later_rules["intune.device_stale_sync"]) == 10


def test_review_r098_tampered_counts_still_render_the_integrity_banner(halcyon_runs: tuple[Path, Path], tmp_path: Path) -> None:
    """A report pack edited after finalization to hold non-numeric counts renders with the integrity banner."""
    run = tmp_path / "tampered"
    shutil.copytree(halcyon_runs[0], run)
    pack_path = run / "reports" / "report-pack.json"
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    alignment = pack.setdefault("baseline_alignment", {})
    alignment.setdefault("frameworks", {})["cisa_scuba"] = {
        "title": "CISA SCuBA",
        "controls": [{"control_id": "MS.AAD.1.1v1", "status": "fail", "open_finding_count": "two", "finding_ids": ["a"]}],
    }
    alignment["secure_score"] = {
        "available": True,
        "overall": {},
        "controls": [{"control_profile_id": "x", "agreement": "agrees", "auditex_open_finding_count": "n/a"}],
    }
    pack_path.write_text(json.dumps(pack), encoding="utf-8")

    data = build_explorer_data(run)
    payload = data["runs"][0] if "runs" in data else data
    assert any(banner["kind"] == "integrity" and banner["title"] == "Bundle changed since it was finalized"
               for banner in payload["banners"])
    control = next(card for card in payload["baselines"]["frameworks"] if card["key"] == "cisa_scuba")["controls"][0]
    assert control["linked"] == 1


def _explorer_rules() -> dict[str, str]:
    css = re.sub(r"/\*.*?\*/", "", resources.files("auditex").joinpath("explorer_assets/explorer.css").read_text(encoding="utf-8"),
                 flags=re.S)
    return {" ".join(selector.split()): body.strip() for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css)}


def test_explorer_speaks_the_report_register_language() -> None:
    """W17: ruled sheets, not framed boxes; status as words; figures with the unit apart. Labels are in sentence case, as in
    the admin portals that its readers work in, where the report keeps its kicker labels."""
    rules = _explorer_rules()

    assert rules[".blueprint"] == "position: relative; border: 0; border-top: var(--rule-w) solid var(--rule);"
    assert not any(".corner" in selector for selector in rules), "the four hidden corner marks and their pseudo-elements are gone (#226)"
    assert rules[".ax-rule"] == "border-bottom: var(--hairline-w) solid var(--hairline);"
    assert "border: 0;" in rules[".ax-pill"] and "font-weight: var(--fw-semibold);" in rules[".ax-pill"]
    assert "border: 0;" in rules[".ax-sev"] and "font-weight: var(--fw-semibold);" in rules[".ax-sev"]
    assert not any("uppercase" in body for body in rules.values())
    assert "font-size: var(--fs-metric);" in rules[".ax-tile .val .v"]
    assert "font-size: var(--fs-body);" in rules[".ax-tile .val .u"] and "color: var(--text-2);" in rules[".ax-tile .val .u"]
    assert "user-select: all;" in rules[".ax-objs li"]


def test_legacy_run_without_risk_is_unknown_and_recorded_clean_stays_clean(tmp_path: Path) -> None:
    run_dir = tmp_path / "legacy"
    run_dir.mkdir()
    (run_dir / "run-manifest.json").write_text('{}', encoding="utf-8")

    run = build_explorer_data(run_dir)
    embedded = _embedded(render_explorer_html(run))["runs"][0]

    assert embedded["risk"] == {"score": None, "grade": "unknown"}
    assert embedded["verdict"] == "Risk is unknown because this run has no recorded risk score."

    reports = run_dir / "reports"
    reports.mkdir()
    (reports / "report-pack.json").write_text(
        '{"summary": {"risk": {"score": 0, "grade": "clean"}}}', encoding="utf-8"
    )
    assert build_explorer_data(run_dir)["risk"] == {"score": 0, "grade": "clean"}


# --- #210, #215: proof states, validation and access claims against the run's own evidence ----------------------


def test_finding_proof_states_are_distinct_and_absent_proof_is_never_supported() -> None:
    from auditex.explorer import _finding_rows

    def proof(statuses: list[str]) -> str:
        rows = [{"finding_id": "f", "proof_status": status} for status in statuses]
        return _finding_rows([{"id": "f", "severity": "high", "title": "t"}], rows)[0]["proof"]

    assert proof([]) == "missing"
    assert proof(["supported", "supported"]) == "supported"
    assert proof(["supported", "unsupported"]) == "partial"
    assert proof(["unsupported"]) == "unresolved"
    assert proof(["missing_evidence"]) == "missing"
    assert proof([""]) == "unresolved", "a row with no recorded status is not support"
    rows = _finding_rows([{"id": "other", "severity": "low", "title": "t"}], [{"finding_id": "f", "proof_status": "supported"}])
    assert rows[0]["proof"] == "missing", "a proof row for another finding is no proof for this one"


def test_explorer_script_ranks_missing_proof_below_supported_and_labels_each_state() -> None:
    from auditex.explorer import render_explorer_html  # noqa: F401  (the script ships inside the page)

    script = (REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js").read_text(encoding="utf-8")
    assert "PROOF_RANK = { supported: 0, partial: 1, unresolved: 2, missing: 3 }" in script
    assert "proofRank(a) - proofRank(b)" in script
    for label in ("Mixed proof", "Unresolved reference", "No proof recorded"):
        assert label in script
    assert "f.proof === 'supported' ? 'supported' : 'partial'" not in script
    assert "Every finding cites the record that proves it" not in script
    assert "Every finding links to the record that proves it" not in script


def test_missing_validation_is_unavailable_not_invalid_and_integrity_stays_separate(
    halcyon_runs: tuple[Path, Path], tmp_path: Path
) -> None:
    run = tmp_path / "copy"
    shutil.copytree(halcyon_runs[0], run)
    assert build_explorer_data(run)["contract_state"] == "valid"

    (run / "validation.json").unlink()
    data = build_explorer_data(run)

    assert data["contract_state"] == "unavailable"
    assert data["contract_valid"] is False  # unchanged field
    assert "status" in data["integrity"]
    script = (REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js").read_text(encoding="utf-8")
    assert "every artifact checksummed in checksums.sha256" not in script
    assert "bundle-hashes.json" in script and "Bundle contract not recorded" in script


def test_findings_source_state_and_pack_only_findings_agree_with_the_report(
    halcyon_runs: tuple[Path, Path], tmp_path: Path
) -> None:
    from auditex.run_bundle import RunBundle

    run = tmp_path / "copy"
    shutil.copytree(halcyon_runs[0], run)
    with_both = build_explorer_data(run)
    assert with_both["findings_source"] == "recorded"
    legacy_file = run / "findings" / "findings.json"
    legacy_file.unlink()
    manifest_file = run / "run-manifest.json"
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    manifest.pop("findings_path", None)  # a manifest that names a vanished file is refused, as the report refuses it
    manifest_file.write_text(json.dumps(manifest), encoding="utf-8")
    pack_only = build_explorer_data(run)  # the pack still carries the findings
    assert len(pack_only["findings"]) == len(RunBundle(run).finding_rows()) == len(with_both["findings"]) > 0

    pack = run / "reports" / "report-pack.json"
    document = json.loads(pack.read_text(encoding="utf-8"))
    document.pop("findings", None)
    pack.write_text(json.dumps(document), encoding="utf-8")
    gone = build_explorer_data(run)
    assert gone["findings_source"] == "missing" and gone["findings"] == []
    legacy_file.write_text("[]", encoding="utf-8")
    assert build_explorer_data(run)["findings_source"] == "empty"


@pytest.mark.parametrize(("read_type", "expected_status"), [("api", "verified"), ("derived", "not_verified"), (None, "not_verified")])
def test_verified_collector_with_a_skipped_section_keeps_its_limitation(tmp_path: Path, read_type: str | None, expected_status: str) -> None:
    from auditex.explorer import _collector_rows
    from azure_tenant_audit.collection_gaps import SECTION_GAP_REASON_TEXT

    reason_code = next(iter(SECTION_GAP_REASON_TEXT))
    run = tmp_path / "run"
    (run / "normalized").mkdir(parents=True)
    (run / "normalized" / "coverage_ledger.json").write_text(
        json.dumps([{"collector": "mail", "coverage_status": "complete", "item_count": 0}]), encoding="utf-8"
    )
    if read_type is not None:
        (run / "coverage.json").write_text(json.dumps([{"collector": "mail", "status": "ok", "type": read_type}]), encoding="utf-8")
    manifest = {
        "selected_collectors": ["mail"], "mode": "live", "platform": "google_workspace",
        "coverage_gaps": [{"section_gaps": [{"collector": "mail", "status": "skipped", "reason": reason_code}]}],
    }

    row = _collector_rows(run, manifest, {})[0]

    assert row["status"] == expected_status
    assert row["limitations"], "the skipped section is carried as its own field"
    assert SECTION_GAP_REASON_TEXT[reason_code] in row["reason"]
    script = (REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js").read_text(encoding="utf-8")
    assert "'Not read: ' + c.limitations.join" in script


def test_access_panel_wording_follows_provider_and_mode_and_header_uses_one_write_source() -> None:
    script = (REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js").read_text(encoding="utf-8")
    # Microsoft-specific read-method claims are only for a live Microsoft 365 run; a replay says it was a replay.
    assert "var live365 = r.platform === 'm365' && r.mode !== 'offline';" in script
    assert "This run replayed a saved sample" in script
    assert "No Graph permission (command-line or offline source)' : 'No permission list recorded" in script
    # Header chip, header sentence and the Access answers all read writeState / contentState.
    assert "Write activity not recorded" in script and "Content reads were not recorded." in script
    assert "write_actions === false ? 'Read-only: nothing was written to the tenant and no mail" not in script


# ---------------------------------------------------------------------------------------------------------------
# #217: the same finding stays identifiable from a baseline control to its proof (human navigation only)
def _explorer_script() -> str:
    return (REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js").read_text(encoding="utf-8")


def test_similar_titles_stay_distinguishable_by_id_across_run_order_changes() -> None:
    from auditex.explorer import _finding_rows

    findings = [
        {"id": "mail:rule-a:contoso", "title": "Mailbox forwarding", "severity": "high"},
        {"id": "mail:rule-b:fabrikam", "title": "Mailbox forwarding", "severity": "high"},
        {"id": "other", "title": "Zzz", "severity": "low"},
    ]
    forward = {row["id"]: row for row in _finding_rows(findings, [])}
    backward = {row["id"]: row for row in _finding_rows(list(reversed(findings)), [])}

    assert set(forward) == {"mail:rule-a:contoso", "mail:rule-b:fabrikam", "other"}
    # Same ordinal for the same finding whatever order the run listed them in; the ID is carried for display.
    assert {key: row["n"] for key, row in forward.items()} == {key: row["n"] for key, row in backward.items()}
    assert forward["mail:rule-a:contoso"]["n"] != forward["mail:rule-b:fabrikam"]["n"]
    script = _explorer_script()
    assert "f.title, f.id, f.object" in script, "the finding ID is indexed for search"
    assert "text: f.id" in script, "the finding ID is shown with an opened finding and on paper"
    assert "'Finding ID ' + f.id" in script, "a closed row names it in the tooltip of the short number"


def test_ordinals_past_999_sort_numerically_and_unknown_severity_is_not_info() -> None:
    from auditex.explorer import _finding_rows

    rows = _finding_rows([{"id": f"f{i:04d}", "title": "Same", "severity": "low"} for i in range(1005)], [])
    assert rows[998]["n"] == "F-999" and rows[999]["n"] == "F-1000" and rows[1004]["ordinal"] == 1005
    # Text order is wrong past 999 ("F-1000" sorts before "F-999"), so the number is carried for tie-breaks.
    assert sorted(row["n"] for row in rows).index("F-1000") < sorted(row["n"] for row in rows).index("F-999")
    assert [row["ordinal"] for row in rows] == list(range(1, 1006))
    script = _explorer_script()
    assert "ordinalOf(a) - ordinalOf(b)" in script and "(a.n < b.n ? -1 : 1)" not in script

    rows = _finding_rows([
        {"id": "i", "title": "Info", "severity": "info"},
        {"id": "u1", "title": "No severity"},
        {"id": "u2", "title": "Odd", "severity": "bogus"},
    ], [])
    by_id = {row["id"]: row["severity"] for row in rows}
    assert by_id == {"i": "info", "u1": "unknown", "u2": "unknown"}
    assert [row["id"] for row in rows][0] == "i", "unknown sorts after informational"
    assert "'unknown'" in script.split("var SEVS =", 1)[1].split(";", 1)[0]


def test_a_control_with_one_linked_finding_leads_to_it_and_browsing_is_labelled() -> None:
    from auditex.explorer import _baselines

    alignment = {"frameworks": {"cis": {"title": "CIS", "version": "1", "controls": [
        {"control_id": "1.1", "title": "One", "status": "fail", "finding_ids": ["f-1"], "open_finding_count": 1},
        {"control_id": "1.2", "title": "Two", "status": "fail", "finding_ids": ["f-1", "f-2"], "open_finding_count": 2},
        {"control_id": "1.3", "title": "None", "status": "pass"},
    ]}}}
    controls = _baselines(alignment)["frameworks"][0]["controls"]
    assert [row["finding_ids"] for row in controls] == [["f-1"], ["f-1", "f-2"], []]
    assert [row["linked"] for row in controls] == [1, 2, 0]
    script = _explorer_script()
    assert "'Open finding ' + exact.n" in script and "openFinding(exact)" in script
    assert "'Browse all ' + f.short + ' findings (" in script, "framework browsing says it is the whole framework"
    assert "'Search findings for ' + ct.id" in script


def test_opening_a_priority_item_scrolls_to_the_row_and_return_restores_search_and_filters() -> None:
    # The page script is not executed in tests (no browser); the behaviour is pinned in the source.
    script = _explorer_script()
    body = script.split("function openFinding(f) {", 1)[1].split("// ----", 1)[0]
    assert "if (filtered().indexOf(f) < 0) clearFilters();" in body, "filters are cleared only if they hide the row"
    assert "back: prev" in body and "focusFid: f.id" in body
    go = script.split("function go(view, extra) {", 1)[1].split("function findingElement", 1)[0]
    assert "scrollIntoView({ block: 'center' })" in go and "else window.scrollTo(0, 0)" in go
    assert "go(back.view, { q: back.q, sev: back.sev, area: back.area, fw: back.fw, status: back.status, limit: back.limit })" in script
    assert "Your earlier search and filters are kept." in script
