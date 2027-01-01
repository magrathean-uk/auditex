"""#211: the Explorer print is a private, whole-run document that does not depend on hidden filters.

The shipped ``explorer.js`` runs under Node with a DOM stub (``explorer_print_harness.js``); synthetic demo runs only.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from auditex.demo import DEMO_AS_OF
from auditex.explorer import build_explorer_bundle
from azure_tenant_audit.cli import run_offline

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "demo_tenant"
HARNESS = Path(__file__).with_name("explorer_print_harness.js")
SCRIPT = REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js"
HTML = REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.html"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node is not installed")


@pytest.fixture(scope="module")
def bundle_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("print")
    assert run_offline(DEMO_DIR / "demo_tenant.json", root, "halcyon", "before", as_of=DEMO_AS_OF) == 0
    data: dict[str, Any] = build_explorer_bundle(root / "halcyon-before")
    path = root / "bundle.json"
    path.write_text(json.dumps(data, default=str), encoding="utf-8")
    return path


def _drive(bundle_path: Path, scenario: str) -> dict[str, Any]:
    done = subprocess.run([str(NODE), str(HARNESS), str(SCRIPT), str(bundle_path), scenario],
                          capture_output=True, text=True, timeout=60, check=False, cwd=bundle_path.parent)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@needs_node
def test_zero_matches_or_expanded_card_print_the_same_scope_as_a_fresh_view(bundle_path: Path) -> None:
    fresh = _drive(bundle_path, "fresh")["printing"]
    findings = json.loads(bundle_path.read_text(encoding="utf-8"))["runs"][0]["findings"]
    expanded = [row for row in findings if row["severity"] in {"critical", "high"}]
    expected_evidence = [
        [row["id"], ref["artifact_path"], f"Continued · {ref['record_key']}"]
        for row in expanded for ref in row["evidence_refs"][:3]
    ]
    assert expanded and expected_evidence
    assert fresh["expanded"] == [row["id"] for row in expanded]
    assert fresh["evidence"] == expected_evidence
    full = re.search(r"Showing (\d+) of (\d+) findings", fresh["findings"])
    assert full and int(full.group(1)) == int(full.group(2)) == len(findings)
    for scenario in ("zero_matches", "expanded_card"):
        run = _drive(bundle_path, scenario)
        if scenario == "expanded_card":
            assert run["initial"]["expanded"] == []
            assert run["before"]["expanded"] == [run["selectedFinding"]]
        else:
            assert "Showing 0 of" in run["before"]["findings"]
        # Same counts and the same evidence scope as a fresh view, whatever was typed or opened on screen.
        assert run["printing"]["findings"] == fresh["findings"], scenario
        assert run["printing"]["cover"] == fresh["cover"], scenario
        assert run["printing"]["expanded"] == fresh["expanded"] and run["printing"]["evidence"] == expected_evidence
        assert "No findings match" not in run["printing"]["findings"]
        assert run["after"]["expanded"] == run["before"]["expanded"]


@needs_node
def test_foothold_filter_does_not_narrow_the_printed_paths(bundle_path: Path) -> None:
    fresh = _drive(bundle_path, "fresh")["printing"]["paths"]
    run = _drive(bundle_path, "foothold")
    routes = json.loads(bundle_path.read_text(encoding="utf-8"))["runs"][0]["attack_paths"]
    summaries = [route["headline"] for route in routes]
    assert len({route["foothold"] for route in routes}) > 1 and all(summary in fresh for summary in summaries)
    # On screen another hop was chosen and the chip left out a route; the print has every route at its break point.
    assert run["hopChosen"]["paths"] != run["initial"]["paths"]
    assert any(summary not in run["before"]["paths"] for summary in summaries)
    assert run["printing"]["paths"] == fresh
    assert run["after"]["paths"] == run["before"]["paths"]


@needs_node
def test_cover_is_a_private_run_print_with_handling_scope_and_limits_and_no_blanket_claims(bundle_path: Path) -> None:
    cover = _drive(bundle_path, "fresh")["printing"]["cover"]
    assert "Private print · local profile" in cover and "Keep this copy inside your organisation" in cover
    assert "Customer handoff pack" not in cover
    assert "Names and identifiers are unmasked" in cover and "auditex report customer-pack" in cover
    assert "Run " in cover and "created" in cover
    assert "whole selected run" in cover and "Screen filters do not apply" in cover
    assert "critical or high-severity findings" in cover and "whether the cited records were found" in cover
    assert "the run’s own records" in cover and "Missing entries leave activity unknown" in cover
    for blanket in ("fully verified", "all evidence is proven", "guarantee"):
        assert blanket not in cover.lower()


def test_button_is_labelled_as_a_private_print_not_a_handoff() -> None:
    assert ">Print (private)<" in HTML.read_text(encoding="utf-8")
    assert "Prints the whole selected run for you, unmasked and not for sharing." in SCRIPT.read_text(encoding="utf-8")
    assert "Handoff PDF" not in SCRIPT.read_text(encoding="utf-8")


@needs_node
@pytest.mark.parametrize(("handling", "expected"), [
    ({}, "Write activity was not recorded. Content reads were not recorded."),
    ({"write_actions": False, "read_only": False}, "The run could not confirm read-only access."),
    ({"write_actions": True, "content_reads": True}, "The run reports writes to the tenant. The run reports reading mail or file contents."),
])
def test_private_print_does_not_assume_no_activity_or_no_findings(
    bundle_path: Path, tmp_path: Path, handling: dict, expected: str
) -> None:
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["runs"][0].update(data_handling=handling, findings_source="missing", findings=[])
    amended = tmp_path / "bundle.json"
    amended.write_text(json.dumps(bundle), encoding="utf-8")
    cover = _drive(amended, "fresh")["printing"]["cover"]
    assert expected in cover and "no tenant writes" not in cover
    assert "no finding count is known" in cover and "0 findings" not in cover


@needs_node
def test_page_button_and_browser_print_prepare_the_same_document(bundle_path: Path) -> None:
    by_event = _drive(bundle_path, "zero_matches")["printing"]
    by_button = _drive(bundle_path, "cancelled")["printing"]  # same typed filter, prepared by the page button
    assert by_button["findings"] == by_event["findings"]
    assert by_button["cover"] == by_event["cover"]
    assert not by_button["coverHidden"]


@needs_node
def test_unavailable_print_leaves_the_previous_view_and_filters_usable(bundle_path: Path) -> None:
    run = _drive(bundle_path, "print_unavailable")
    assert run["printCalls"] == 1 and run["printTheme"] == "light"
    assert run["before"]["theme"] == run["after"]["theme"] == "dark"
    assert run["after"]["coverHidden"] and run["after"]["findings"] == run["before"]["findings"]
    assert run["searchValueAfter"] == "" or run["searchValueAfter"] is None


@needs_node
def test_cancelled_print_without_afterprint_is_released_by_the_next_touch(bundle_path: Path) -> None:
    run = _drive(bundle_path, "cancelled")
    assert run["printCalls"] == 1 and not run["printing"]["coverHidden"]
    assert run["after"]["coverHidden"]
    assert run["after"]["findings"] == run["before"]["findings"]  # the typed filter and its zero matches come back
    assert run["searchValueAfter"] == "zzz-no-such-finding"
