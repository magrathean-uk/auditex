"""The scope of a run is read from its files once, and says the same for every platform and older layout."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from auditex import collector_scope
from auditex.collector_scope import (
    PROBE_RESULT,
    RunScope,
    run_platform,
    run_scope,
    selectable_collectors,
    selected_collectors,
)
from auditex.run_bundle import RunBundle

M365 = tuple(selectable_collectors("m365"))
OPT_IN = tuple(name for name, row in selectable_collectors("m365").items() if row.get("enabled") is False)
RETIRED = sorted(collector_scope.RETIRED_COLLECTORS)[0]


def _bundle(tmp_path: Path, manifest: dict[str, Any], **files: Any) -> RunBundle:
    for name, content in {"run-manifest": manifest, **files}.items():
        (tmp_path / f"{name.replace('_', '-')}.json").write_text(json.dumps(content), encoding="utf-8")
    return RunBundle(tmp_path)


def _without(*names: str, of: tuple[str, ...] = M365) -> tuple[str, ...]:
    return tuple(name for name in of if name not in names)


@pytest.mark.parametrize(("manifest", "files", "selected", "catalogue"), [
    ({"platform": "m365", "selected_collectors": ["identity", "teams"]}, {}, ("identity", "teams"), M365),
    # An older run names its platform beside its data handling, or not at all.
    ({"selected_collectors": ["gmail_settings"]}, {"data_handling": {"platform": "google_workspace", "collectors": ["users"]}},
     ("gmail_settings", "users"), tuple(selectable_collectors("google_workspace"))),
    ({"collectors": ["identity"]}, {}, ("identity",), M365),
    ({"collectors": ["identity"]}, {"data_handling": ["identity"]}, ("identity",), M365),
    # A retired collector stays selected in the run that names it. A name that no platform knows counts only where the run
    # selected it.
    ({"selected_collectors": ["identity", RETIRED, "unknown"]}, {"summary": {"collectors": [{"name": "teams"}, {"name": "other"}]}},
     ("identity", RETIRED, "unknown", "teams"), M365),
    ({"selected_collectors": ["identity"], "coverage_gaps": [{"unread_collectors": ["licensing"]}, "text"]},
     {"preflight_plan": {"skipped_collectors": [{"collector": "security"}]}}, ("identity", "security", "licensing"), M365),
    ({"selected_collectors": ["identity"]}, {"preflight_plan": ["security"]}, ("identity",), M365),
    ({"platform": "other", "selected_collectors": ["identity"]}, {}, ("identity",), ()),
    ({}, {}, (), ()),  # a run without a record of its selection claims to have left nothing out
])
def test_the_scope_names_what_was_selected_and_left_out(
    tmp_path: Path, manifest: dict[str, Any], files: dict[str, Any], selected: tuple[str, ...], catalogue: tuple[str, ...],
) -> None:
    bundle = _bundle(tmp_path, manifest, **files)

    left_out = _without(*selected, of=catalogue)
    assert run_scope(bundle) == RunScope(selected, left_out, tuple(name for name in left_out if name in OPT_IN and catalogue == M365))
    assert selected_collectors(bundle) == list(selected)


def test_a_probe_states_no_collector_it_left_out(tmp_path: Path) -> None:
    scope = run_scope(_bundle(tmp_path, {"probe_mode": "live", "selected_collectors": ["identity"]}))
    assert scope == RunScope(("identity",), probe=True) and scope.note.endswith(PROBE_RESULT[1:])


def test_one_scope_reads_the_platform_the_selection_and_the_catalogue_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: Counter[str] = Counter()

    class Counting(RunBundle):
        def data_handling(self) -> Any:
            calls["data_handling"] += 1
            return super().data_handling()

    load = collector_scope.collector_definitions
    monkeypatch.setattr(collector_scope, "collector_definitions", lambda: calls.update(["catalogue"]) or load())
    _bundle(tmp_path, {"selected_collectors": ["identity"]}, data_handling={"platform": "m365"})
    bundle = Counting(tmp_path)

    first = run_scope(bundle)
    assert calls == {"data_handling": 1, "catalogue": 1}

    # Nothing is kept for the next calculation: a run that changed is read again.
    (tmp_path / "data-handling.json").write_text(json.dumps({"platform": "google_workspace"}), encoding="utf-8")
    assert run_platform(bundle) == "google_workspace"
    assert first.left_out == _without("identity") and run_scope(bundle).left_out == tuple(selectable_collectors("google_workspace"))
