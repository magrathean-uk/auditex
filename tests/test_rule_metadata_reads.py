"""Rule metadata is read and converted once for each operation, and the answers stay the same (#513)."""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from gate_support import finding, offline_run, write_findings

from auditex import rules
from auditex.answer_digest import admit_assessment
from auditex.compare import build_finding_delta
from auditex.gate import gate_drift
from auditex.report_policies import _load_policy_section
from auditex.rule_assessment import assess_run
from auditex.run_bundle import RunBundle
from azure_tenant_audit import scuba_assessment
from azure_tenant_audit.resources import RESOURCE_ROOT_ENV, open_text_resource
from azure_tenant_audit.rule_parameters import recorded_rule_ids, rule_only_in
from azure_tenant_audit.scuba_assessment import (
    GWS_BASELINE,
    derive_explainer,
    policy_catalogue,
    shared_policy_sections,
)

pytest_plugins = ("test_gws_scuba_projection",)
M365_SECTIONS = "configs/scuba-policy-sections.json"
GWS_SECTIONS = "configs/scuba-gws-policy-sections.json"


# ---- rule membership ---------------------------------------------------------------------------------------------------

class _CountedList(list):
    """A recorded rule list that counts how often it is walked in full."""

    walks = 0

    def __iter__(self) -> Iterator[Any]:
        self.walks += 1
        return super().__iter__()


@pytest.fixture()
def pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, dict[Path, _CountedList]]:
    """Two runs with several added and several vanished findings, whose releases each lack rules the other has."""
    baseline, current = offline_run(tmp_path, "baseline"), offline_run(tmp_path, "current")
    write_findings(baseline, [finding(name, rule_id=f"rule.{name}") for name in ("gone1", "gone2", "dropped")])
    write_findings(current, [finding(name, rule_id=f"rule.{name}") for name in ("new1", "new2", "added", "unlisted")])
    common = ["rule.gone1", "rule.gone2", "rule.new1", "rule.new2"]
    recorded = {baseline: _CountedList([*common, "rule.dropped"]), current: _CountedList([*common, "rule.added"])}
    manifest = RunBundle.manifest
    monkeypatch.setattr(
        RunBundle, "manifest", lambda self: {**manifest(self), "rule_ids": recorded[Path(self.run_dir)]}
    )
    return baseline, current, recorded


def test_compare_converts_each_rule_list_once(pair: tuple[Path, Path, dict[Path, _CountedList]]) -> None:
    baseline, current, recorded = pair
    delta = build_finding_delta({"path": str(baseline)}, {"path": str(current)})
    assert [row["id"] for row in delta["new"]] == ["new1", "new2", "unlisted"]
    assert [(row["id"], row["reason"]) for row in delta["newly_assessed"]] == [("added", "rule_not_in_baseline")]
    assert {row["id"]: row["reason"] for row in delta["not_reassessed"]}["dropped"] == "rule_not_in_current"
    assert {path: rows.walks for path, rows in recorded.items()} == {baseline: 1, current: 1}


def test_gate_drift_converts_each_rule_list_once(pair: tuple[Path, Path, dict[Path, _CountedList]]) -> None:
    baseline, current, recorded = pair
    result = gate_drift(baseline_run_dir=str(baseline), current_run_dir=str(current), fail_on="high")
    assert result["pass"] is False
    assert [row["id"] for row in result["new"]] == ["new1", "new2", "unlisted"]
    assert [(row["id"], row["reason"]) for row in result["newly_assessed"]] == [("added", "rule_not_in_baseline")]
    assert {row["id"]: row["reason"] for row in result["not_reassessed"]}["dropped"] == "rule_not_in_current"
    assert {path: rows.walks for path, rows in recorded.items()} == {baseline: 1, current: 1}


@pytest.mark.parametrize(("having", "lacking", "only"), [
    (["r"], ["x"], True),
    (["r"], ["r"], False),
    (["x"], ["y"], False),  # neither release lists the rule
    ([], ["x"], True),      # an empty list means the release's rules are unknown
    (None, ["x"], True),
    (["r"], [], False),
    (["r"], None, False),
    (["r"], "x", False),
])
def test_an_empty_or_malformed_rule_list_stays_unknown(having: Any, lacking: Any, only: bool) -> None:
    lists = [recorded_rule_ids(None if value is None else {"rule_ids": value}) for value in (having, lacking)]
    assert rule_only_in("r", *lists) is only


# ---- rule inventory ----------------------------------------------------------------------------------------------------

def _pack_file(revision: str) -> str:
    rule = {"name": f"custom.{revision}", "tags": ["b", "a"], "license_tiers": ["p2"]}
    other = {"name": "custom.any", "license_tiers": ["all"]}
    return json.dumps({
        "rules": [rule, other],
        "packs": [{"name": f"pack.{revision}", "rules": ["custom.first", "custom.second"]}],
    })


def test_one_inventory_request_reads_the_pack_file_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "packs.json"
    source.write_text(_pack_file("first"), encoding="utf-8")
    reads: list[Path] = []
    read_text = Path.read_text

    def replaced_after_read(self: Path, *args: Any, **kwargs: Any) -> str:
        text = read_text(self, *args, **kwargs)
        if self == source:
            reads.append(self)
            source.write_text(_pack_file("second"), encoding="utf-8")
        return text

    monkeypatch.setattr(Path, "read_text", replaced_after_read)
    first = rules.list_rule_inventory(path=source, license_tier="p2")
    assert [(row["name"], row["tags"], row["packs"]) for row in first] == [
        ("custom.any", [], []), ("custom.first", ["a", "b"], ["pack.first"]),
    ]
    assert len(reads) == 1
    # The next request sees the changed file.
    second = rules.list_rule_inventory(path=source)
    assert [(row["name"], row["packs"]) for row in second] == [("custom.any", []), ("custom.second", ["pack.second"])]
    assert len(reads) == 2


@pytest.mark.parametrize(("text", "names", "packs"), [
    (None, [], []),
    ("{", [], []),
    ("[]", [], []),
    ('{"rules": {"name": "x"}, "packs": [{"name": "p", "rules": ["x"]}]}', [], ["p"]),
    ('{"rules": [{"name": "x"}, 1], "packs": {"name": "p"}}', ["x"], []),
    ('{"rules": [{"name": "x"}], "packs": [{"rules": ["x"]}, null, {"name": "p"}]}', ["x"], ["p"]),
])
def test_an_unusable_part_of_a_pack_file_leaves_the_other_part(
    tmp_path: Path, text: str | None, names: list[str], packs: list[str],
) -> None:
    source = tmp_path / "packs.json"
    if text is not None:
        source.write_text(text, encoding="utf-8")
    assert [row["name"] for row in rules.list_rule_inventory(path=source)] == names
    assert [row["name"] for row in rules.list_rule_packs(source)] == packs


def test_each_framework_list_is_normalised_once(monkeypatch: pytest.MonkeyPatch) -> None:
    normalise, seen = rules._string_list, []
    monkeypatch.setattr(rules, "_string_list", lambda value: seen.append(value) or normalise(value))
    mappings = {
        "absent": None, "text": "1.1", "empty": [], "null": [None], "repeated": ["2", "1", "2"], "blank": [""],
        "mixed": [3, None, "3", "a", True],
    }
    assert rules._framework_mappings(mappings) == {"repeated": ["1", "2"], "blank": [""], "mixed": ["3", "True", "a"]}
    assert seen == list(mappings.values())
    assert rules._framework_mappings(None) == {}


# ---- policy section order ----------------------------------------------------------------------------------------------

@pytest.fixture()
def section_reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    reads: list[str] = []

    def counted(resource: str) -> str:
        if resource in {M365_SECTIONS, GWS_SECTIONS}:
            reads.append(resource)
        return open_text_resource(resource)

    monkeypatch.setattr(scuba_assessment, "open_text_resource", counted)
    return reads


@pytest.fixture()
def m365_run(tmp_path: Path) -> Path:
    root = tmp_path / "m365"
    root.mkdir()
    (root / "run-manifest.json").write_text('{"run_id": "metadata-test"}', encoding="utf-8")
    (root / "model_assessment.json").write_text(json.dumps(assess_run(root)), encoding="utf-8")
    return root


def _explained(assessment: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for row in assessment["policies"] if "explainer" in row]


def test_a_report_reads_the_policy_sections_once_for_all_explanations(m365_run: Path, section_reads: list[str]) -> None:
    rows = _explained(json.loads((m365_run / "model_assessment.json").read_text(encoding="utf-8")))
    assert len(rows) > 50
    shown, _ = _load_policy_section(m365_run, {"run_id": "metadata-test"})
    assert [(row["policy_id"], row["explainer"]) for row in shown] == [(row["policy_id"], row["explainer"]) for row in rows]
    assert section_reads == [M365_SECTIONS] * 2  # the validation of the assessment, then the explanations


def test_a_google_assessment_reads_the_policy_sections_once_for_all_explanations(
    bundle: Path, section_reads: list[str],
) -> None:
    assert len(_explained(assess_run(bundle))) > 50
    every = section_reads.copy()
    section_reads.clear()
    assert len(_explained(assess_run(bundle, policies=["GWS.GMAIL.4.1v1"]))) == 1
    assert every == section_reads


def test_withheld_google_answers_read_the_policy_sections_once(bundle: Path, section_reads: list[str]) -> None:
    assessment = assess_run(bundle)
    for section in assessment["projection"]["sections"].values():
        section["status"] = "unavailable"
    section_reads.clear()
    admitted = admit_assessment(assessment, {"run_id": assessment["run_id"], "platform": "google_workspace"})
    changed = [row for row, before in zip(admitted["policies"], assessment["policies"], strict=True) if row is not before]
    assert len(changed) > 1
    assert {row["rule_precheck"]["cell"] for row in changed} == {"section_not_collected"}
    assert section_reads == [GWS_SECTIONS] * 2  # the criteria of the rebuilt rows, then their explanations
    assert all(row["explainer"] == derive_explainer(row) for row in changed)


def test_shared_sections_give_the_same_explanations_in_any_order(
    m365_run: Path, bundle: Path, section_reads: list[str],
) -> None:
    rows = [*_explained(json.loads((m365_run / "model_assessment.json").read_text(encoding="utf-8"))),
            *_explained(assess_run(bundle))]
    alone = {row["policy_id"]: derive_explainer(row) for row in rows}
    assert None not in alone.values()
    for order in (rows, rows[::-1], rows[::2] + rows[1::2]):
        section_reads.clear()
        with shared_policy_sections():
            with shared_policy_sections():
                first = {order[0]["policy_id"]: derive_explainer(order[0])}
            assert {**first, **{row["policy_id"]: derive_explainer(row) for row in order[1:]}} == alone
        assert sorted(section_reads) == sorted([M365_SECTIONS, GWS_SECTIONS])


def test_a_later_operation_reads_its_own_resource_root(
    m365_run: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = "MS.AAD.1.1v1"
    rows = _explained(json.loads((m365_run / "model_assessment.json").read_text(encoding="utf-8")))
    row = next(row for row in rows if row["policy_id"] == policy)
    with shared_policy_sections():
        shipped = derive_explainer(row)
    changed = json.loads(open_text_resource(M365_SECTIONS))
    changed["policies"][policy]["sections"].reverse()
    root = tmp_path / "resources"
    (root / "configs").mkdir(parents=True)
    (root / M365_SECTIONS).write_text(json.dumps(changed), encoding="utf-8")
    monkeypatch.setenv(RESOURCE_ROOT_ENV, str(root))
    with shared_policy_sections():
        other = derive_explainer(row)
    assert shipped is not None and other is not None
    assert (shipped["evidence_refs"], other["evidence_refs"]) == (["e0", "e1", "e2"], ["e0", "e2", "e1"])
    assert derive_explainer(row) == other  # outside an operation every call reads the root in force


def test_the_shared_sections_end_with_a_failed_operation(section_reads: list[str]) -> None:
    with pytest.raises(RuntimeError), shared_policy_sections():
        scuba_assessment._policy_section_order("GWS.GMAIL.4.1v1").clear()  # a caller's copy
        assert scuba_assessment._policy_section_order("GWS.GMAIL.4.1v1")
        raise RuntimeError
    assert scuba_assessment._policy_section_order("GWS.GMAIL.4.1v1") == (
        policy_catalogue(GWS_BASELINE)["policies"]["GWS.GMAIL.4.1v1"]["sections"])
    assert section_reads == [GWS_SECTIONS] * 3
