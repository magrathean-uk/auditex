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
    full = re.search(r"Showing (\d+) of (\d+) findings", fresh["findings"])
    assert full and int(full.group(1)) == int(full.group(2)) > 0  # every recorded finding, none narrowed
    for scenario in ("zero_matches", "expanded_card"):
        run = _drive(bundle_path, scenario)
        assert "Showing 0 of" in run["before"]["findings"] or scenario == "expanded_card"
        # Same counts and the same evidence scope as a fresh view, whatever was typed or opened on screen.
        assert run["printing"]["findings"] == fresh["findings"], scenario
        assert run["printing"]["cover"] == fresh["cover"], scenario
        assert "No findings match" not in run["printing"]["findings"]


@needs_node
def test_foothold_filter_does_not_narrow_the_printed_paths() -> None:
    js = SCRIPT.read_text(encoding="utf-8")
    assert "if (S.printing || !S.foot || p.foothold === S.foot)" in js  # the paths list ignores the chip while printing
    assert "!S.printing && S.hop[p.id] !== undefined" in js  # and the selected hop falls back to the break point


@needs_node
def test_cover_is_a_private_run_print_with_handling_scope_and_limits_and_no_blanket_claims(bundle_path: Path) -> None:
    cover = _drive(bundle_path, "fresh")["printing"]["cover"]
    assert "Private run print" in cover and "not the customer pack" in cover
    assert "Customer handoff pack" not in cover
    assert "Handling: local profile" in cover and "auditex report customer-pack" in cover
    assert "Run " in cover and "created" in cover
    assert "whole selected run" in cover and "critical and high findings are expanded" in cover
    assert "the run’s own records, not an independent check" in cover
    for blanket in ("fully verified", "all evidence is proven", "guarantee"):
        assert blanket not in cover.lower()


def test_button_is_labelled_as_a_private_print_not_a_handoff() -> None:
    assert ">Print this run (private)<" in HTML.read_text(encoding="utf-8")
    assert "Handoff PDF" not in SCRIPT.read_text(encoding="utf-8")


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
    assert run["after"]["coverHidden"] and run["after"]["findings"] == run["before"]["findings"]
    assert run["searchValueAfter"] == "" or run["searchValueAfter"] is None


@needs_node
def test_cancelled_print_without_afterprint_is_released_by_the_next_touch(bundle_path: Path) -> None:
    run = _drive(bundle_path, "cancelled")
    assert run["printCalls"] == 1 and not run["printing"]["coverHidden"]
    assert run["after"]["coverHidden"]
    assert run["after"]["findings"] == run["before"]["findings"]  # the typed filter and its zero matches come back
    assert run["searchValueAfter"] == "zzz-no-such-finding"
