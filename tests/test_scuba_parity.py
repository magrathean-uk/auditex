"""scripts/scuba-parity.py: CISA tool verdicts against Auditex SCuBA answers, on synthetic example.com fixtures."""
from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "scuba-parity.py"
FIXTURES = ROOT / "tests" / "fixtures" / "scuba-parity"
GEAR = FIXTURES / "scubagear-results.json"
GOGGLES = FIXTURES / "scubagoggles-results.json"
M365_ASSESSMENT = FIXTURES / "auditex-m365-assessment.json"
GWS_ASSESSMENT = FIXTURES / "auditex-gws-assessment.json"
SAME_INPUT = ROOT / "tests" / "fixtures" / "scubagear-export" / "mocktenant-scubaresults.json"
SENTINELS = ("SENTINEL-TENANT-ID", "SENTINEL-DISPLAY-NAME", "SENTINEL-DETAILS-TEXT", "admin@example.com",
             "11111111-1111-4111-8111-111111111111", "SENTINEL-NOT-A-SECRET")

_spec = importlib.util.spec_from_file_location("scuba_parity_tool", SCRIPT)
parity = importlib.util.module_from_spec(_spec)
sys.modules["scuba_parity_tool"] = parity
_spec.loader.exec_module(parity)

FIXED = {
    "cisa": "scuba-parity: the CISA result file is not a readable ScubaGear or ScubaGoggles result\n",
    "cisa_value": "scuba-parity: the CISA result file holds an unrecognised Result value\n",
    "auditex": "scuba-parity: the Auditex assessment is not readable\n",
    "platform": "scuba-parity: the CISA result and the Auditex assessment cover different platforms\n",
    "out": "scuba-parity: the output directory must be new or empty and not a link\n",
    "same_input": "scuba-parity: same-input mode needs a ScubaGear result file with its embedded export\n",
    "write": "scuba-parity: the parity report could not be written\n",
}


def _run(argv, capsys):
    code = parity.main([str(item) for item in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _rows(out_dir: Path) -> dict[str, tuple]:
    report = json.loads((out_dir / "scuba-parity.json").read_text(encoding="utf-8"))
    policy_ids = [row["policy_id"] for row in report["rows"]]
    assert len(policy_ids) == len(set(policy_ids)), "duplicate policy ID in parity output"
    assert policy_ids == sorted(policy_ids), "parity output must be in policy ID order"
    return {row["policy_id"]: (row["category"], row["divergences"], row["cisa_result"], row["cisa_verdict"],
                               row["auditex_verdict"], row["auditex_reason_code"]) for row in report["rows"]}


@pytest.mark.parametrize("changes", [(1, 0), (2, 0, 1), (0, 1, 2)])
def test_parity_rows_detect_reordering_and_either_position_of_a_conflicting_duplicate(tmp_path, changes):
    rows = [
        {"policy_id": "MS.AAD.7.1v1", "category": "agree", "divergences": [], "cisa_result": "Pass",
         "cisa_verdict": "pass", "auditex_verdict": "met", "auditex_reason_code": "ga_count_in_range"},
        {"policy_id": "MS.AAD.7.2v1", "category": "documented_divergence", "divergences": ["D107"],
         "cisa_result": "Fail", "cisa_verdict": "fail", "auditex_verdict": "met",
         "auditex_reason_code": "least_privilege_ok"},
    ]
    rows.append({**rows[0], "cisa_result": "Fail", "cisa_verdict": "fail"})
    (tmp_path / "scuba-parity.json").write_text(json.dumps({"rows": [rows[i] for i in changes]}), encoding="utf-8")
    with pytest.raises(AssertionError, match="duplicate policy ID|policy ID order"):
        _rows(tmp_path)


def test_vocabularies_are_explicit_literals():
    assert parity.CISA_RESULTS == {
        "Pass": "pass", "Fail": "fail", "Warning": "fail", "N/A": "manual", "No events found": "no_events",
        "Error": "error", "Error - Test results missing": "error", "-": "deleted"}
    assert parity.CISA_OVERLAYS == {"Omitted": "omitted", "Incorrect result": "annotated_incorrect"}
    assert parity.AUDITEX_VERDICTS == ("met", "not_met", "not_applicable", "not_assessed")


def test_shared_scubagear_literals_match_the_export_adapter():
    from auditex.scubagear_export import VERDICT_MAP
    # The adapter's baseline: Pass pass, Fail fail, Warning fail, N/A not_assessed. Parity agrees on each.
    assert VERDICT_MAP == {"Pass": "pass", "Fail": "fail", "Warning": "fail", "N/A": "not_assessed"}
    for literal, status in VERDICT_MAP.items():
        decided = parity.CISA_RESULTS[literal] in parity.CISA_DECIDED
        assert (parity.CISA_RESULTS[literal] if decided else "not_assessed") == status


def test_reason_codes_outside_the_rule_catalogue_are_not_copied(tmp_path, capsys):
    doc = json.loads(M365_ASSESSMENT.read_text(encoding="utf-8"))
    row = next(r for r in doc["policies"] if r["policy_id"] == "MS.EXO.6.1v1")
    row["rule_precheck"]["reason_code"] = "tenant.onmicrosoft.com"
    path = tmp_path / "model_assessment.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([GEAR, path, "--out", tmp_path / "out"], capsys)[0] == 0
    assert _rows(tmp_path / "out")["MS.EXO.6.1v1"][5] == "unlisted_reason_code"
    for name in ("scuba-parity.json", "scuba-parity.md"):
        assert "onmicrosoft" not in (tmp_path / "out" / name).read_text(encoding="utf-8")


def test_a_value_rule_row_with_a_foreign_reason_code_is_an_invalid_row_not_a_verdict(tmp_path, capsys):
    doc = json.loads(M365_ASSESSMENT.read_text(encoding="utf-8"))
    doc["policies"][0]["rule_precheck"]["reason_code"] = "tenant.onmicrosoft.com"
    path = tmp_path / "model_assessment.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([GEAR, path, "--out", tmp_path / "out"], capsys)[0] == 0
    assert _rows(tmp_path / "out")["MS.AAD.7.1v1"][:6] == (
        "auditex_row_invalid", [], "Pass", "pass", "invalid", "row_invalid")


@pytest.mark.parametrize("reason", [["rule_precheck"], {"x": 1}, 7])
def test_non_string_reason_exits_2(tmp_path, capsys, reason):
    doc = json.loads(M365_ASSESSMENT.read_text(encoding="utf-8"))
    doc["policies"][0]["reason"] = reason
    path = tmp_path / "model_assessment.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([GEAR, path, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["auditex"])


def test_non_ascii_digits_in_ids_are_refused(tmp_path, capsys):
    doc = _gear()
    _controls(doc)[0]["Control ID"] = "MS.AAD.\u0667.1v1"
    source = tmp_path / "results.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])


def test_unreadable_auditex_folder_exits_2_without_a_path(tmp_path, capsys):
    locked = tmp_path / "locked"
    (locked / "run").mkdir(parents=True)
    locked.chmod(0)
    try:
        code, stdout, err = _run([GEAR, locked / "run", "--out", tmp_path / "out"], capsys)
    finally:
        locked.chmod(0o700)
    assert (code, stdout, err) == (2, "", FIXED["auditex"])


def test_tilde_paths_are_not_expanded(tmp_path, capsys):
    code, _, err = _run(["~nouser-parity/a.json", M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)
    assert (code, err) == (2, FIXED["cisa"])


def test_a_row_without_limitations_is_refused_not_read_as_unknown(tmp_path, capsys):
    doc = json.loads(M365_ASSESSMENT.read_text(encoding="utf-8"))
    del doc["policies"][4]["limitations"]
    path = tmp_path / "model_assessment.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([GEAR, path, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["auditex"])


def test_scubagear_two_input_every_category(tmp_path, capsys):
    out = tmp_path / "out"
    code, stdout, err = _run([GEAR, M365_ASSESSMENT, "--out", out], capsys)
    assert (code, err) == (0, "")
    assert _rows(out) == {
        "MS.AAD.3.3v2": ("agree", [], "Pass", "pass", "not_applicable", "policy_not_applicable_authenticator_disabled"),
        "MS.AAD.7.1v1": ("agree", [], "Pass", "pass", "met", "ga_count_in_range"),
        "MS.AAD.7.2v1": ("documented_divergence", ["D107"], "Fail", "fail", "met", "least_privilege_ok"),
        "MS.AAD.7.3v1": ("agree", [], "Warning", "fail", "not_met", "federated_admin_found"),
        "MS.AAD.7.4v1": ("auditex_decided", [], "N/A", "manual", "met", "no_violation_found"),
        "MS.AAD.7.5v1": ("neither_decided", [], "Error", "error", "not_assessed", "data_unavailable_section_empty"),
        "MS.AAD.7.6v1": ("documented_divergence", ["D15"], "Pass", "pass", "not_assessed",
                         "data_unavailable_section_empty"),
        "MS.AAD.7.8v1": ("disagreement", [], "Fail", "fail", "met", "no_violation_found"),
        "MS.EXO.1.1v2": ("agree", [], "Omitted", "pass", "met", "no_violation_found"),
        "MS.EXO.2.2v3": ("agree", [], "Incorrect result", "fail", "not_met", "violation_found"),
        "MS.EXO.3.1v1": ("neither_decided", [], "-", "deleted", "not_assessed", "data_unavailable_dns_answer_empty"),
        "MS.EXO.4.1v1": ("auditex_not_assessed", [], "Pass", "pass", "not_assessed", "rule_not_implemented"),
        "MS.EXO.5.1v1": ("auditex_not_assessed", [], "Pass", "pass", "not_assessed", "not_a_rule_answer"),
        "MS.EXO.6.1v1": ("auditex_not_assessed", [], "Pass", "pass", "not_assessed", "absent_section"),
        "MS.EXO.9.9v1": ("cisa_only", [], "Pass", "pass", None, None),
        "MS.TEAMS.1.1v1": ("auditex_only", [], None, None, "met", "no_violation_found"),
    }
    assert json.loads(stdout)["counts"] == {
        "agree": 5, "auditex_decided": 1, "auditex_not_assessed": 3, "auditex_only": 1, "auditex_row_invalid": 0,
        "cisa_only": 1, "disagreement": 1, "documented_divergence": 2, "neither_decided": 2, "release_delta": 0}
    report = json.loads((out / "scuba-parity.json").read_text(encoding="utf-8"))
    assert (report["cisa_tool"], report["cisa_tool_version"], report["version_matches"], report["mode"]) == (
        "ScubaGear", "2.0.0", True, "two-input")
    assert (report["pinned_version"], report["rule_reference"], report["full_parity"]) == (
        "2.0.0", "cisagov/ScubaGear@2446ad723b7f55031cc02c8aca244d731d468cba", False)
    assert report["release_delta_policies"] == []
    markdown = (out / "scuba-parity.md").read_text(encoding="utf-8")
    assert "| MS.AAD.7.2v1 | Fail | fail | met | least_privilege_ok | documented_divergence | D107 |" in markdown
    assert "| disagreement | 1 |" in markdown


def test_scubagoggles_two_input_divergences_and_no_events(tmp_path, capsys):
    out = tmp_path / "out"
    code, _, err = _run([GOGGLES, GWS_ASSESSMENT, "--out", out], capsys)
    assert (code, err) == (0, "")
    assert _rows(out) == {
        "GWS.GMAIL.7.5v1": ("documented_divergence", ["D4"], "Pass", "pass", "not_met", "unit_violates"),
        "GWS.COMMONCONTROLS.1.4v1": ("documented_divergence", ["D5"], "Pass", "pass", "not_met", "unit_violates"),
        "GWS.CHAT.5.1v1": ("documented_divergence", ["D19"], "No events found", "no_events", "not_met", "unit_violates"),
        "GWS.CALENDAR.1.1v1": ("neither_decided", [], "No events found", "no_events", "not_assessed",
                               "data_unavailable_setting_absent"),
        "GWS.MEET.1.1v1": ("auditex_decided", [], "conflicting rows", "conflicting_rows", "met", "no_unit_violates"),
        "GWS.DRIVEDOCS.1.1v1": ("agree", [], "Warning", "fail", "not_met", "unit_violates"),
        # D2 is scoped to its reason code: the same pair with another reason is not documented.
        "GWS.ASSUREDCONTROLS.1.1v1": ("documented_divergence", ["D2"], "Pass", "pass", "not_assessed",
                                      "data_unavailable_setting_absent"),
        # An incomplete policy read: Auditex withholds, ScubaGoggles judges what it holds (parity-coverage D3300).
        "GWS.ASSUREDCONTROLS.1.2v1": ("documented_divergence", ["D3300"], "Pass", "pass", "not_assessed",
                                      "data_unavailable_policy_read_incomplete"),
    }


def test_same_input_mode_runs_the_adapter_on_the_embedded_export(tmp_path, capsys):
    out = tmp_path / "out"
    code, stdout, err = _run([SAME_INPUT, "--same-input", "--out", out], capsys)
    assert (code, err) == (0, "")
    rows = _rows(out)
    assert {pid: rows[pid] for pid in ("MS.AAD.1.1v1", "MS.AAD.7.1v1", "MS.AAD.7.2v1", "MS.AAD.7.3v1",
                                         "MS.AAD.7.4v1")} == {
        "MS.AAD.1.1v1": ("neither_decided", [], "Error", "error", "not_assessed", "data_unusable_policy_set"),
        "MS.AAD.7.1v1": ("agree", [], "Pass", "pass", "met", "ga_count_in_range"),
        "MS.AAD.7.2v1": ("documented_divergence", ["D107"], "Fail", "fail", "met", "least_privilege_ok"),
        "MS.AAD.7.3v1": ("agree", [], "Warning", "fail", "not_met", "federated_admin_found"),
        "MS.AAD.7.4v1": ("neither_decided", [], "N/A", "manual", "not_assessed", "data_unavailable_no_licence"),
    }
    assert {row[0] for pid, row in rows.items() if pid not in {"MS.AAD.1.1v1", "MS.AAD.7.1v1", "MS.AAD.7.2v1",
                                                               "MS.AAD.7.3v1", "MS.AAD.7.4v1"}} == {"auditex_only"}
    # 102 scored rows plus the one typed manual row (MS.SECURITYSUITE.5.2v1), which the embedded export does not name.
    assert len(rows) == 103
    assert rows["MS.SECURITYSUITE.5.2v1"] == ("auditex_only", [], None, None, "not_assessed",
                                              "data_unavailable_manual_check")
    report = json.loads((out / "scuba-parity.json").read_text(encoding="utf-8"))
    assert (report["mode"], report["cisa_tool_version"], report["version_matches"]) == ("same-input", "2.0.0", True)
    assert sorted(p.name for p in out.iterdir()) == ["scuba-parity.json", "scuba-parity.md"]
    assert json.loads(stdout)["mode"] == "same-input"


def _private_tmp(tmp_path, monkeypatch) -> Path:
    scratch = tmp_path / "private-tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


def test_same_input_mode_writes_nothing_from_the_export(tmp_path, capsys, monkeypatch):
    scratch = _private_tmp(tmp_path, monkeypatch)
    doc = json.loads(SAME_INPUT.read_text(encoding="utf-8"))
    tenant_id = doc["Raw"]["tenant_id"]
    policy = next(p for p in doc["Raw"]["conditional_access_policies"] if p.get("State") == "enabled")
    policy["GrantControls"]["BuiltInControls"] = ["mfa"]
    policy["Conditions"].setdefault("Locations", {})
    policy["Conditions"]["Locations"] = {"IncludeLocations": ["22222222-2222-4222-8222-222222222222"]}
    policy["DisplayName"] = tenant_id
    source = tmp_path / "results.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    out = tmp_path / "out"
    code, stdout, err = _run([source, "--same-input", "--out", out], capsys)
    assert (code, err) == (0, "")
    assert sorted(p.name for p in out.iterdir()) == ["scuba-parity.json", "scuba-parity.md"]
    for text in [stdout] + [p.read_text(encoding="utf-8") for p in out.iterdir()]:
        assert tenant_id not in text and "22222222-2222-4222-8222-222222222222" not in text
        assert str(tmp_path) not in text
    assert list(scratch.iterdir()) == []


def test_same_input_adapter_failure_leaves_no_scratch_and_no_out(tmp_path, capsys, monkeypatch):
    scratch = _private_tmp(tmp_path, monkeypatch)
    import auditex.rule_assessment as rule_assessment

    def broken(export_path, output_dir, **_):
        Path(output_dir).mkdir(parents=True)
        (Path(output_dir) / "model_assessment.json").write_text("SENTINEL-TENANT-ID", encoding="utf-8")
        raise RuntimeError("SENTINEL-TENANT-ID")
    monkeypatch.setattr(rule_assessment, "assess_scubagear_export", broken)
    code, stdout, err = _run([SAME_INPUT, "--same-input", "--out", tmp_path / "out"], capsys)
    assert (code, stdout, err) == (
        2, "", "scuba-parity: Auditex could not assess the export embedded in the ScubaGear result\n")
    assert list(scratch.iterdir()) == [] and not (tmp_path / "out").exists()


def _gear_with(policy_id: str, version: str, result: str = "Fail") -> dict:
    doc = _gear()
    doc["MetaData"]["ToolVersion"] = version
    for control in _controls(doc):
        if control["Control ID"] == "MS.AAD.7.8v1":
            control.update({"Control ID": policy_id, "Result": result})
    return doc


def _rule_row(policy_id: str, cell_name: str) -> dict:
    """A policy row the writer would accept: built from the shipped catalogue cell and the writer's own answer."""
    from azure_tenant_audit.scuba_precheck import precheck_response
    from azure_tenant_audit.value_rules.catalogue import (
        cell_entry,
        citation_variants,
        row_for,
    )
    value_row = row_for(policy_id)
    cell = cell_entry(policy_id, cell_name, value_row)
    detail = {"class": "value_rule", "rule_id": value_row["rule_id"], "section": list(citation_variants(cell)[0]),
              "cell": cell_name, "reason_code": cell["reason_code"], "reason_text": cell["reason_texts"][0],
              "field": None, "value": None}
    policy = json.loads((ROOT / "configs" / "scuba-policy-sections.json").read_text())["policies"][policy_id]
    answer = precheck_response(detail, policy["policy_item"], policy["sections"], verdict=cell["verdict"],
                               late_evidence=True)
    row = copy.deepcopy(_assessment()["policies"][0])
    row.update({"policy_id": policy_id, "rule_precheck": detail, **answer})
    return row


def _assessment_with(policy_id: str, cell_name: str) -> dict:
    doc = _assessment()
    index = next(i for i, row in enumerate(doc["policies"]) if row["policy_id"] == "MS.AAD.7.8v1")
    doc["policies"][index] = _rule_row(policy_id, cell_name)
    return doc


def _two_input(tmp_path, capsys, cisa_doc, assessment_doc, *extra):
    source, assessment = tmp_path / "results.json", tmp_path / "model_assessment.json"
    source.write_text(json.dumps(cisa_doc), encoding="utf-8")
    assessment.write_text(json.dumps(assessment_doc), encoding="utf-8")
    return _run([source, assessment, "--out", tmp_path / "out", *extra], capsys)


CITED_PAIR = {"policy_id": "MS.AAD.5.5v1", "cisa": ("fail",), "auditex": ("met",),
              "cite": "cisagov/ScubaGear#0000 (synthetic pair for the mechanism test)"}


@pytest.mark.parametrize(("version", "result", "category", "matches"), [
    ("2.0.0", "Fail", "release_delta", True), ("1.8.0", "Fail", "disagreement", False),
    ("2.0.0", "Pass", "agree", True), ("2.0.0", "Error", "auditex_decided", True)])
def test_a_cited_release_pair_is_labelled_only_on_the_pinned_release_and_never_for_an_error(
        tmp_path, capsys, monkeypatch, version, result, category, matches):
    monkeypatch.setitem(parity.RELEASE_DELTAS, "ScubaGear", (CITED_PAIR,))
    code = _two_input(tmp_path, capsys, _gear_with("MS.AAD.5.5v1", version, result),
                      _assessment_with("MS.AAD.5.5v1", "restrictions_compliant"))[0]
    assert code == 0
    assert _rows(tmp_path / "out")["MS.AAD.5.5v1"][0] == category
    report = json.loads((tmp_path / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
    assert (report["version_matches"], report["full_parity"]) == (matches, False)


def _met_cell(policy_id: str) -> str:
    """The first catalogue cell answering met that no documented D row already explains against a CISA fail."""
    from azure_tenant_audit.value_rules.catalogue import cell_entry, cells_for, row_for
    entries = parity.load_divergences()
    for name in cells_for(policy_id):
        cell = cell_entry(policy_id, name, row_for(policy_id))
        if cell["verdict"] == "met" and not parity.matching_divergences(
                entries, policy_id, "fail", "met", cell["reason_code"]):
            return name
    raise AssertionError("no unexplained met cell")


@pytest.mark.parametrize("policy_id", ["MS.AAD.5.5v1", "MS.AAD.9.1v1"])
def test_a_release_flag_never_hides_an_unexplained_contradiction(tmp_path, capsys, policy_id):
    """Review round 2 blocker 2: Fail against met on a policy changed since the rule reference was release_delta,
    exit 0 under --strict, full parity yes."""
    code = _two_input(tmp_path, capsys, _gear_with(policy_id, "2.0.0"),
                      _assessment_with(policy_id, _met_cell(policy_id)), "--strict")[0]
    assert code == 1
    assert _rows(tmp_path / "out")[policy_id][:5] == ("disagreement", [], "Fail", "fail", "met")
    report = json.loads((tmp_path / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
    assert (report["full_parity"], report["release_delta_policies"]) == (False, [])


def test_the_release_delta_map_names_cited_verdict_pairs_only():
    for tool, items in parity.RELEASE_DELTAS.items():
        for item in items:
            assert set(item) == {"policy_id", "cisa", "auditex", "cite"} and item["cite"].startswith("cisagov/")
            assert set(item["cisa"]) <= parity.RELEASE_DELTA_CISA and set(item["auditex"]) <= set(parity.AUDITEX_VERDICTS)
            assert parity.TOOLS[tool]["id"].fullmatch(item["policy_id"])


def _tamper_claim_true(row):
    row["claims"][0]["value"] = True
    row["comparison"]["model_status"] = "pass"


def _tamper_citation(row):
    row["claims"][0]["evidence_ids"] = ["e0", "e999"]


def _tamper_cell_text(row):
    row["rule_precheck"]["reason_text"] = "Requirement met: every administrator is cloud only."


def _tamper_cell_name(row):
    row["rule_precheck"]["cell"] = "no_such_cell"


def _tamper_section(row):
    row["rule_precheck"]["section"] = ["conditional_access_policies"]


@pytest.mark.parametrize("tamper", [_tamper_claim_true, _tamper_citation, _tamper_cell_text, _tamper_cell_name,
                                    _tamper_section])
def test_a_row_failing_the_writers_checks_is_never_a_confirmed_verdict(tmp_path, capsys, tamper):
    """Review round 2 blocker 1: the catalogue cell said federated_admin_found (not met); the claim, the evidence ids
    or the cell were changed, the comparator still read met or not met and agreed with a CISA Pass."""
    cisa, assessment = _gear(), _assessment()
    next(c for c in _controls(cisa) if c["Control ID"] == "MS.AAD.7.3v1")["Result"] = "Pass"
    tamper(next(r for r in assessment["policies"] if r["policy_id"] == "MS.AAD.7.3v1"))
    code = _two_input(tmp_path, capsys, cisa, assessment, "--strict")[0]
    row = _rows(tmp_path / "out")["MS.AAD.7.3v1"]
    assert (code, row[0], row[4:]) == (1, "auditex_row_invalid", ("invalid", "row_invalid"))
    report = json.loads((tmp_path / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
    assert report["full_parity"] is False and report["counts"]["auditex_row_invalid"] == 1


def _gws_assessment() -> dict:
    return json.loads(GWS_ASSESSMENT.read_text(encoding="utf-8"))


def _gws_row(policy_id: str, value_row: dict, cell_name: str | None, cell: dict, cited: list[str], text: str) -> dict:
    """A Google Workspace row as the writer gives it: a catalogue answer and the writer's own claims for it."""
    from azure_tenant_audit.scuba_assessment import GWS_BASELINE, policy_catalogue
    from azure_tenant_audit.value_rules.record import as_pack_response
    policy = policy_catalogue(GWS_BASELINE)["policies"][policy_id]
    row = copy.deepcopy(_gws_assessment()["policies"][0])
    row["rule_precheck"].update(rule_id=value_row["rule_id"], cell=cell_name, section=cited,
                                reason_code=cell["reason_code"], reason_text=text)
    row.update(policy_id=policy_id, **as_pack_response(
        {"verdict": cell["verdict"], "reason_code": cell["reason_code"], "cited_sections": cited},
        policy["criticality"], policy["sections"]))
    return row


def _strict_gws(tmp_path, capsys, row: dict, result: str, **changes) -> tuple:
    """One Google Workspace row against one ScubaGoggles result, under --strict: exit code and the compared row."""
    cisa = json.loads(GOGGLES.read_text(encoding="utf-8"))
    cisa["Results"] = {"x": [{"Controls": [{"Control ID": row["policy_id"], "Result": result}]}]}
    code, _, err = _two_input(tmp_path, capsys, cisa, {**_gws_assessment(), "policies": [row], **changes}, "--strict")
    assert err == ""
    return code, _rows(tmp_path / "out")[row["policy_id"]]


def test_every_google_workspace_answer_the_writer_can_give_is_read() -> None:
    from azure_tenant_audit.value_rules.catalogue import citation_variants
    from azure_tenant_audit.value_rules.gws import catalogue as gws
    from azure_tenant_audit.value_rules.record import MISSING_SECTIONS
    for policy_id in gws.rule_policies():
        value_row = gws.row_for(policy_id)
        failed = gws.shared_reason("rule_evaluation_failed")
        answers = [(None, failed, list(value_row["sections"]), failed["reason_text"])]
        for name, cell in value_row["cells"].items():
            for cited in citation_variants(cell):
                text = (MISSING_SECTIONS + ", ".join(cited) + "." if name == "section_not_collected"
                        else cell["reason_texts"][0])
                answers.append((name, cell, list(cited), text))
        for name, cell, cited, text in answers:
            document = {**_gws_assessment(), "policies": [_gws_row(policy_id, value_row, name, cell, cited, text)]}
            assert parity.load_auditex(document=document) == {
                policy_id: {"verdict": cell["verdict"], "reason_code": cell["reason_code"]}}, (policy_id, name)


def _tamper_rule(row):
    row["rule_precheck"]["rule_id"] = "GWS.GMAIL.7.5v1.setting"


def _tamper_cell(row):
    row["rule_precheck"]["cell"] = "no_unit_violates"


def _tamper_reason_code(row):
    row["rule_precheck"]["reason_code"] = "no_unit_violates"


def _tamper_rule_class(row):
    row["rule_precheck"]["class"] = "empty_required_list"


def _tamper_criticality(row):
    row["claims"][1]["value"] = "SHOULD"


@pytest.mark.parametrize("tamper", [
    _tamper_rule, _tamper_cell, _tamper_reason_code, _tamper_cell_text, _tamper_section, _tamper_rule_class,
    _tamper_citation, _tamper_claim_true, _tamper_criticality])
def test_a_google_workspace_row_failing_the_writers_checks_is_never_a_verdict(tmp_path, capsys, tamper):
    """A row with another policy's rule id read as agreement, with full parity and exit 0 under --strict."""
    row = next(r for r in _gws_assessment()["policies"] if r["policy_id"] == "GWS.DRIVEDOCS.1.1v1")
    sound = copy.deepcopy(row)
    tamper(row)
    (tmp_path / "sound").mkdir()
    assert _strict_gws(tmp_path / "sound", capsys, sound, "Warning") == (
        0, ("agree", [], "Warning", "fail", "not_met", "unit_violates"))
    for result in ("Warning", "Pass"):
        (tmp_path / result).mkdir()
        code, got = _strict_gws(tmp_path / result, capsys, row, result)
        assert (code, got[0], got[4:]) == (1, "auditex_row_invalid", ("invalid", "row_invalid"))
        report = json.loads((tmp_path / result / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
        assert report["full_parity"] is False


def test_a_google_workspace_row_under_a_schema_without_a_baseline_is_invalid(tmp_path, capsys):
    row = next(r for r in _gws_assessment()["policies"] if r["policy_id"] == "GWS.DRIVEDOCS.1.1v1")
    code, got = _strict_gws(tmp_path, capsys, row, "Warning", schema_version="2026-11-22")
    assert (code, got[0]) == (1, "auditex_row_invalid")


@pytest.mark.parametrize(("policy_id", "change", "code", "category"), [
    ("GWS.GEMINI.3.1v1", {}, 0, "neither_decided"),
    ("GWS.GEMINI.3.1v1", {"reason_text": "Data unavailable: no read-only Google Workspace API exposes this setting; check "
                          "it by hand in the Admin console against the baseline text."}, 0, "neither_decided"),
    ("GWS.GEMINI.3.1v1", {"rule_id": "GWS.MEET.6.3v1.manual_only"}, 1, "auditex_row_invalid"),
    ("GWS.GEMINI.3.1v1", {"reason_text": "Data unavailable: no API exposes this setting."}, 1, "auditex_row_invalid"),
    ("GWS.MEET.3.1v1", {}, 1, "auditex_row_invalid")])  # this policy never had a manual answer
def test_a_manual_answer_saved_before_its_policy_had_a_rule_is_still_read(
        tmp_path, capsys, policy_id, change, code, category):
    from azure_tenant_audit.value_rules.gws import catalogue as gws
    value_row = {**gws.row_for("GWS.MEET.6.3v1"), "rule_id": f"{policy_id}.manual_only"}
    cell = value_row["cells"]["manual_check"]
    row = _gws_row(policy_id, value_row, "manual_check", cell, list(cell["cited"]), cell["reason_texts"][0])
    row["rule_precheck"].update(change)
    assert (code, category) == (lambda got: (got[0], got[1][0]))(_strict_gws(tmp_path, capsys, row, "N/A"))


def test_full_parity_reads_no_when_strict_finds_a_disagreement(tmp_path, capsys):
    """Review round 2 medium: Pass against a writer-valid not_met row was a disagreement, exit 1, Full parity yes."""
    cisa = _gear()
    cisa["MetaData"]["ToolVersion"] = "2.0.0"
    cisa["Results"] = {"AAD": [{"Controls": [{"Control ID": "MS.AAD.7.3v1", "Result": "Pass"}]}]}
    assessment = _assessment()
    assessment["policies"] = [r for r in assessment["policies"] if r["policy_id"] == "MS.AAD.7.3v1"]
    code, stdout, _ = _two_input(tmp_path, capsys, cisa, assessment, "--strict")
    assert code == 1 and json.loads(stdout)["counts"]["disagreement"] == 1
    assert json.loads(stdout)["full_parity"] is False
    assert "Full parity: no" in (tmp_path / "out" / "scuba-parity.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("raw", ['"Raw": {"transport_rule": , "test": 1}',
                                 '"Raw": {"accepted_domains": [], "accepted_domains": []}'])
def test_the_scubagear_parser_exceptions_do_not_apply_to_scubagoggles(tmp_path, capsys, raw):
    text = GOGGLES.read_text(encoding="utf-8")
    index = text.index("{") + 1
    source = tmp_path / "results.json"
    source.write_text(text[:index] + raw + "," + text[index:], encoding="utf-8")
    assert _run([source, GWS_ASSESSMENT, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])
    assert not (tmp_path / "out").exists()


def test_a_v1_8_report_never_claims_parity_for_security_suite_or_power_bi(tmp_path, capsys):
    doc = _gear()
    doc["MetaData"]["ToolVersion"] = "1.8.0"
    _controls(doc).append({"Control ID": "MS.DEFENDER.1.1v1", "Result": "Pass"})
    assessment = _assessment()
    for policy_id in ("MS.SECURITYSUITE.1.1v1", "MS.POWERBI.1.1v1"):
        assessment["policies"].append({**copy.deepcopy(assessment["policies"][0]), "policy_id": policy_id})
    source, path = tmp_path / "results.json", tmp_path / "model_assessment.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    path.write_text(json.dumps(assessment), encoding="utf-8")
    code, stdout, _ = _run([source, path, "--out", tmp_path / "out"], capsys)
    assert code == 0
    rows = _rows(tmp_path / "out")
    assert (rows["MS.DEFENDER.1.1v1"][0], rows["MS.SECURITYSUITE.1.1v1"][0], rows["MS.POWERBI.1.1v1"][0]) == (
        "cisa_only", "auditex_only", "auditex_only")
    assert (json.loads(stdout)["version_matches"], json.loads(stdout)["full_parity"]) == (False, False)


def _duplicate_accepted_domains(text: str) -> str:
    doc = json.loads(text)
    value = json.dumps(doc["Raw"]["accepted_domains"])
    anchor = '"Raw": {'
    index = text.index(anchor) + len(anchor)
    return text[:index] + f'"accepted_domains": {value},' + text[index:]


def test_duplicate_accepted_domains_in_the_export_is_accepted_like_the_adapter(tmp_path, capsys):
    source = tmp_path / "results.json"
    source.write_text(_duplicate_accepted_domains(SAME_INPUT.read_text(encoding="utf-8")), encoding="utf-8")
    code, _, err = _run([source, "--same-input", "--out", tmp_path / "out"], capsys)
    assert (code, err) == (0, "")
    report = json.loads((tmp_path / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
    assert report["cisa_input_repaired"] is False
    assert _rows(tmp_path / "out")["MS.AAD.7.1v1"][:4] == ("agree", [], "Pass", "pass")


def test_a_duplicate_outside_the_export_is_refused(tmp_path, capsys):
    text = SAME_INPUT.read_text(encoding="utf-8")
    index = text.index('"MetaData": {') + len('"MetaData": {')
    source = tmp_path / "results.json"
    source.write_text(text[:index] + '"accepted_domains": [], "accepted_domains": [],' + text[index:],
                      encoding="utf-8")
    assert _run([source, "--same-input", "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])


def test_a_repaired_file_keeps_its_declared_tool(tmp_path, capsys):
    doc = json.loads(SAME_INPUT.read_text(encoding="utf-8"))
    doc["MetaData"]["Tool"] = "ScubaGoggles"
    source = tmp_path / "results.json"
    source.write_text(_with_null_array(json.dumps(doc, indent=1), '"Raw": {', "transport_rule"), encoding="utf-8")
    assert _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])
    assert not (tmp_path / "out").exists()


def test_a_repair_outside_the_export_is_refused(tmp_path, capsys):
    text = SAME_INPUT.read_text(encoding="utf-8")
    index = text.index("{") + 1
    source = tmp_path / "results.json"
    source.write_text(text[:index] + '"SummaryFromReview": ,' + text[index:], encoding="utf-8")
    assert _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])
    assert not (tmp_path / "out").exists()


def test_a_scubagoggles_error_is_never_a_documented_divergence(tmp_path, capsys):
    doc = json.loads(GOGGLES.read_text(encoding="utf-8"))
    rows = [c for groups in doc["Results"].values() for g in groups for c in g["Controls"]
            if c["Control ID"] == "GWS.CHAT.5.1v1"]
    assert rows
    for control in rows:
        control["Result"] = "Error"
    source = tmp_path / "results.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([source, GWS_ASSESSMENT, "--out", tmp_path / "out"], capsys)[0] == 0
    assert _rows(tmp_path / "out")["GWS.CHAT.5.1v1"][:5] == ("auditex_decided", [], "Error", "error", "not_met")


def test_a_second_invocation_never_removes_the_first_ones_reports(tmp_path, capsys, monkeypatch):
    out = tmp_path / "out"
    out.mkdir()
    assert _run([GEAR, M365_ASSESSMENT, "--out", out], capsys)[0] == 0
    before = {p.name: p.read_bytes() for p in out.iterdir()}
    # The race the review found: both invocations passed the empty-directory check before either wrote.
    monkeypatch.setattr(parity, "_prepare_out", lambda _out: None)
    assert _run([GEAR, M365_ASSESSMENT, "--out", out], capsys)[::2] == (2, FIXED["write"])
    assert {p.name: p.read_bytes() for p in out.iterdir()} == before


@pytest.mark.parametrize(("cisa", "auditex"), [(GEAR, M365_ASSESSMENT), (GOGGLES, GWS_ASSESSMENT)])
def test_outputs_hold_no_tenant_text_or_paths(tmp_path, capsys, cisa, auditex):
    out = tmp_path / "out"
    code, stdout, err = _run([cisa, auditex, "--out", out], capsys)
    assert code == 0
    for text in (stdout, err, (out / "scuba-parity.json").read_text(encoding="utf-8"),
                 (out / "scuba-parity.md").read_text(encoding="utf-8")):
        assert not any(sentinel in text for sentinel in SENTINELS)
        assert str(tmp_path) not in text and str(ROOT) not in text and "example.com" not in text
    assert sorted(p.name for p in out.iterdir()) == ["scuba-parity.json", "scuba-parity.md"]
    assert {oct(p.stat().st_mode & 0o777) for p in out.iterdir()} == {"0o600"}


def _gear() -> dict:
    return json.loads(GEAR.read_text(encoding="utf-8"))


def _controls(doc: dict) -> list:
    return doc["Results"]["AAD"][0]["Controls"]


def _set_result(value):
    def mutate(doc):
        _controls(doc)[0]["Result"] = value
    return mutate


def _set_original(value):
    def mutate(doc):
        _controls(doc)[0].update({"Result": "Incorrect result", "OriginalResult": value})
    return mutate


@pytest.mark.parametrize("mutate", [
    _set_result("Passed"), _set_result("pass"), _set_result("PASS"), _set_result(""), _set_result("Manual"),
    _set_result("No Events Found"), _set_original("Passed"), _set_original("SENTINEL-DETAILS-TEXT"),
])
def test_unknown_verdict_strings_are_refused(tmp_path, capsys, mutate):
    doc = _gear()
    mutate(doc)
    source = tmp_path / "results.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    code, stdout, err = _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)
    assert (code, stdout, err) == (2, "", FIXED["cisa_value"])
    assert not (tmp_path / "out").exists()


def _drop(key):
    def mutate(doc):
        del doc[key]
    return mutate


def _cisa_mutations():
    def non_string_result(doc):
        _controls(doc)[0]["Result"] = None

    def bad_id(doc):
        _controls(doc)[0]["Control ID"] = "MS.AAD.7.1 SENTINEL-DETAILS-TEXT"

    def mixed_platforms(doc):
        _controls(doc)[0]["Control ID"] = "GWS.GMAIL.1.1v1"

    def declared_other_tool(doc):
        doc["MetaData"]["Tool"] = "ScubaGoggles"

    def empty_results(doc):
        doc["Results"] = {}

    def no_controls(doc):
        doc["Results"] = {"AAD": [{"GroupName": "Synthetic", "Controls": []}]}

    def controls_not_list(doc):
        doc["Results"]["AAD"][0]["Controls"] = {"MS.AAD.7.1v1": "Pass"}

    def control_not_object(doc):
        _controls(doc)[0] = "Pass"

    def group_not_object(doc):
        doc["Results"]["AAD"] = ["Pass"]

    return [_drop("MetaData"), _drop("Results"), non_string_result, bad_id, mixed_platforms, declared_other_tool,
            empty_results, no_controls, controls_not_list, control_not_object, group_not_object]


@pytest.mark.parametrize("mutate", _cisa_mutations())
def test_malformed_cisa_result_exits_2_with_a_fixed_message(tmp_path, capsys, mutate):
    doc = _gear()
    mutate(doc)
    source = tmp_path / "SENTINEL-DETAILS-TEXT.json"
    source.write_text(json.dumps(doc), encoding="utf-8")
    code, stdout, err = _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)
    assert (code, stdout, err) == (2, "", FIXED["cisa"])
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("payload", [
    b"", b"null", b"[]", b"{", b"\xff\xfe", b'{"MetaData": {}, "MetaData": {}, "Results": {}}',
    b'{"MetaData": {}, "Results": {"AAD": [{"Controls": [{"Control ID": "MS.AAD.7.1v1", "Result": "Pass", '
    b'"Score": NaN}]}]}}',
])
def test_unparseable_cisa_result_exits_2(tmp_path, capsys, payload):
    source = tmp_path / "SENTINEL-DETAILS-TEXT.json"
    source.write_bytes(payload)
    code, stdout, err = _run([source, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)
    assert (code, stdout, err) == (2, "", FIXED["cisa"])


def _with_null_array(text: str, anchor: str, key: str) -> str:
    index = text.index(anchor) + len(anchor)
    return text[:index] + f'"{key}": ,' + text[index:]


def test_powershell_null_array_in_raw_is_repaired_like_the_adapter(tmp_path, capsys):
    source = tmp_path / "results.json"
    source.write_text(_with_null_array(SAME_INPUT.read_text(encoding="utf-8"), '"Raw": {', "transport_rule"),
                      encoding="utf-8")
    code, _, err = _run([source, "--same-input", "--out", tmp_path / "out"], capsys)
    assert (code, err) == (0, "")
    report = json.loads((tmp_path / "out" / "scuba-parity.json").read_text(encoding="utf-8"))
    assert (report["cisa_input_repaired"], report["cisa_tool_version"]) == (True, "2.0.0")
    assert _rows(tmp_path / "out")["MS.AAD.7.1v1"][:4] == ("agree", [], "Pass", "pass")


def test_a_repair_inside_results_is_refused(tmp_path, capsys):
    source = tmp_path / "results.json"
    source.write_text(_with_null_array(SAME_INPUT.read_text(encoding="utf-8"), '"GroupName": "Mock",', "Notes"),
                      encoding="utf-8")
    assert _run([source, "--same-input", "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["cisa"])
    assert not (tmp_path / "out").exists()


def test_missing_and_linked_inputs_exit_2(tmp_path, capsys):
    missing = tmp_path / "SENTINEL-DETAILS-TEXT.json"
    assert _run([missing, M365_ASSESSMENT, "--out", tmp_path / "o1"], capsys)[2] == FIXED["cisa"]
    link = tmp_path / "link.json"
    link.symlink_to(GEAR)
    assert _run([link, M365_ASSESSMENT, "--out", tmp_path / "o2"], capsys)[::2] == (2, FIXED["cisa"])
    assert _run([tmp_path, M365_ASSESSMENT, "--out", tmp_path / "o3"], capsys)[::2] == (2, FIXED["cisa"])


def _assessment() -> dict:
    return json.loads(M365_ASSESSMENT.read_text(encoding="utf-8"))


def _auditex_mutations():
    def no_policies(doc):
        doc["policies"] = []

    def duplicate_policy(doc):
        doc["policies"].append(copy.deepcopy(doc["policies"][0]))

    def bad_policy_id(doc):
        doc["policies"][0]["policy_id"] = "SENTINEL-DETAILS-TEXT"

    def string_claim_value(doc):
        doc["policies"][0]["claims"][0]["value"] = "true"

    def unknown_with_value(doc):
        doc["policies"][0]["claims"][0].update({"status": "unknown", "value": False})

    def inferred_without_limitation(doc):
        doc["policies"][0]["claims"][0].update({"status": "inferred", "value": True})

    def no_requirement_claim(doc):
        doc["policies"][0]["claims"] = doc["policies"][0]["claims"][1:]

    def reason_code_free_text(doc):
        doc["policies"][0]["rule_precheck"]["reason_code"] = "SENTINEL DETAILS TEXT"

    def no_rule_precheck(doc):
        del doc["policies"][0]["rule_precheck"]

    def claims_not_list(doc):
        doc["policies"][0]["claims"] = None

    def not_applicable_without_limitations(doc):
        doc["policies"][6]["limitations"] = None

    # Review blocker 1: each of these left MS.AAD.7.1v1 a confirmed met before the repair.
    def invalid_row(doc):
        doc["policies"][0]["validation_status"] = "invalid"

    def null_evidence(doc):
        doc["policies"][0]["claims"][0]["evidence_ids"] = None

    def empty_evidence(doc):
        doc["policies"][0]["claims"][0]["evidence_ids"] = []

    def absent_section_with_a_verdict(doc):
        doc["policies"][0]["rule_precheck"].update({"class": "absent_section", "reason_code": "absent_section"})

    def absent_section_not_met(doc):
        absent_section_with_a_verdict(doc)
        doc["policies"][0]["claims"][0]["value"] = False

    def null_precheck_class(doc):
        doc["policies"][0]["rule_precheck"]["class"] = None

    def null_limitations(doc):
        doc["policies"][0]["limitations"] = None

    def list_schema_version(doc):
        doc["schema_version"] = ["2026-11-22"]

    def unknown_schema_version(doc):
        doc["schema_version"] = "2099-01-01"

    def value_rule_in_a_pre_rule_file(doc):
        doc["schema_version"] = "2026-10-29"
        for row in doc["policies"]:
            if "rule_precheck" in row:
                for key in ("cell", "reason_code", "reason_text"):
                    row["rule_precheck"].pop(key, None)

    def model_attempts_on_a_rule_row(doc):
        doc["policies"][0]["attempts"] = 1

    def prompt_hash_on_a_rule_row(doc):
        doc["policies"][0]["prompt_sha256"] = "0" * 64

    def confirmed_claim_on_an_uncovered_row(doc):
        doc["policies"][11]["claims"][0].update({"status": "confirmed", "value": True, "evidence_ids": ["e0"]})

    def third_claim(doc):
        doc["policies"][0]["claims"].append(copy.deepcopy(doc["policies"][0]["claims"][1]))

    return [no_policies, duplicate_policy, bad_policy_id, string_claim_value, unknown_with_value,
            inferred_without_limitation, no_requirement_claim, reason_code_free_text, no_rule_precheck,
            claims_not_list, not_applicable_without_limitations, _drop("policies"), invalid_row, null_evidence,
            empty_evidence, absent_section_with_a_verdict, absent_section_not_met, null_precheck_class,
            null_limitations, list_schema_version, unknown_schema_version, _drop("schema_version"),
            value_rule_in_a_pre_rule_file, model_attempts_on_a_rule_row, prompt_hash_on_a_rule_row,
            confirmed_claim_on_an_uncovered_row, third_claim]


@pytest.mark.parametrize("mutate", _auditex_mutations())
def test_malformed_auditex_assessment_exits_2_and_writes_nothing(tmp_path, capsys, mutate):
    doc = _assessment()
    mutate(doc)
    run = tmp_path / "SENTINEL-DETAILS-TEXT"
    run.mkdir()
    (run / "model_assessment.json").write_text(json.dumps(doc), encoding="utf-8")
    code, stdout, err = _run([GEAR, run, "--out", tmp_path / "out"], capsys)
    assert (code, stdout, err) == (2, "", FIXED["auditex"])
    assert not (tmp_path / "out").exists()


def test_historical_rule_precheck_rows_still_load(tmp_path, capsys):
    """A 2026-10-29 file (pre-value-rule contract): a closed gate reads not_applicable, an empty required list
    not_met and an absent section not_assessed, each with its class as the reason code."""
    doc = _assessment()
    doc["schema_version"] = "2026-10-29"
    base = doc["policies"][0]
    shapes = {
        "MS.AAD.7.1v1": ("closed_gate", "inferred", True, ["policy_not_applicable"]),
        "MS.AAD.7.3v1": ("empty_required_list", "confirmed", False, []),
        "MS.AAD.7.6v1": ("absent_section", "unknown", None, ["required_evidence_section_not_collected"]),
    }
    rows = []
    for policy_id, (rule_class, status, value, limitations) in shapes.items():
        row = copy.deepcopy(base)
        row.update({"policy_id": policy_id, "limitations": limitations,
                    "rule_precheck": {"class": rule_class, "rule_id": "synthetic", "section": ["synthetic_section"],
                                      "field": None, "value": None}})
        row["claims"][0].update({"status": status, "value": value})
        row["comparison"]["model_status"] = {True: "pass", False: "fail"}.get(value) if status == "confirmed" else None
        rows.append(row)
    doc["policies"] = rows
    path = tmp_path / "model_assessment.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert _run([GEAR, path, "--out", tmp_path / "out"], capsys)[0] == 0
    got = {pid: row[4:] for pid, row in _rows(tmp_path / "out").items() if pid in shapes}
    assert got == {"MS.AAD.7.1v1": ("not_applicable", "closed_gate"),
                   "MS.AAD.7.3v1": ("not_met", "empty_required_list"),
                   "MS.AAD.7.6v1": ("not_assessed", "absent_section")}


def test_run_folder_without_assessment_exits_2(tmp_path, capsys):
    assert _run([GEAR, tmp_path, "--out", tmp_path / "out"], capsys)[::2] == (2, FIXED["auditex"])


def test_platform_mismatch_exits_2(tmp_path, capsys):
    code, _, err = _run([GOGGLES, M365_ASSESSMENT, "--out", tmp_path / "out"], capsys)
    assert (code, err) == (2, FIXED["platform"])
    assert not (tmp_path / "out").exists()


def test_same_input_needs_a_scubagear_file_with_raw(tmp_path, capsys):
    assert _run([GOGGLES, "--same-input", "--out", tmp_path / "o1"], capsys)[::2] == (2, FIXED["same_input"])
    assert _run([GEAR, "--same-input", "--out", tmp_path / "o2"], capsys)[::2] == (2, FIXED["same_input"])
    assert not (tmp_path / "o1").exists() and not (tmp_path / "o2").exists()


def test_output_directory_must_be_new_or_empty(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    assert _run([GEAR, M365_ASSESSMENT, "--out", out], capsys)[::2] == (2, FIXED["out"])
    assert sorted(p.name for p in out.iterdir()) == ["keep.txt"]
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    assert _run([GEAR, M365_ASSESSMENT, "--out", link], capsys)[::2] == (2, FIXED["out"])


def test_strict_exits_1_on_an_open_row(tmp_path, capsys):
    assert _run([GEAR, M365_ASSESSMENT, "--out", tmp_path / "o1", "--strict"], capsys)[0] == 1
    # No disagreement here, but Auditex decided a policy on which ScubaGoggles gave conflicting rows.
    assert _run([GOGGLES, GWS_ASSESSMENT, "--out", tmp_path / "o2", "--strict"], capsys)[0] == 1


@pytest.mark.parametrize(("result", "answered", "category", "code"), [
    ("Pass", True, "agree", 0), ("Pass", False, "auditex_not_assessed", 1), ("Fail", False, "auditex_not_assessed", 1),
    ("Error", True, "auditex_decided", 1), ("Error", False, "neither_decided", 0)])
def test_an_answer_only_one_side_gave_is_open(tmp_path, capsys, result, answered, category, code):
    """Rules that stop answering must not look like agreement in the headline or in the exit code."""
    policy_id = "MS.AAD.5.5v1"
    cisa = _gear()
    cisa["MetaData"]["ToolVersion"] = "2.0.0"
    cisa["Results"] = {"AAD": [{"Controls": [{"Control ID": policy_id, "Result": result}]}]}
    assessment = _assessment()
    unanswered = next(row for row in assessment["policies"] if row["reason"] == "rule_not_implemented")
    assessment["policies"] = [_rule_row(policy_id, "restrictions_compliant") if answered
                              else {**unanswered, "policy_id": policy_id}]
    got, stdout, _ = _two_input(tmp_path, capsys, cisa, assessment, "--strict")
    assert _rows(tmp_path / "out")[policy_id][0] == category
    assert (got, json.loads(stdout)["full_parity"]) == (code, code == 0)


@pytest.mark.parametrize(("policy_id", "cell", "did"), [
    ("MS.POWERBI.1.1v1", "setting_disabled", "D2604"), ("MS.POWERPLATFORM.2.1v1", "default_environment_covered", "D2610"),
    ("MS.AAD.5.3v1", "admin_consent_workflow_on", "D2005")])
def test_a_state_only_a_generated_export_holds_never_explains_a_real_difference(policy_id, cell, did):
    """ScubaGear fails and Auditex passes: the row stays open and only names the entry to check."""
    cisa = {"tool": "ScubaGear", "version": "2.0.0", "repaired": False,
            "rows": {policy_id: {"result": "Fail", "verdict": "fail"}}}
    report = parity.compare(cisa, {policy_id: {"verdict": "met", "reason_code": cell}}, parity.load_divergences(),
                            mode="same-input")
    row = report["rows"][0]
    assert (row["category"], row["divergences"], row["unchecked_divergences"]) == ("disagreement", [], [did])
    assert report["full_parity"] is False and f"| disagreement | check {did} |" in parity.render_markdown(report)


@pytest.mark.parametrize("argv", [
    ["CISA", "AUDITEX", "--out", "OUT", "--stric"],
    ["CISA", "--same-inp", "--out", "OUT"],
    ["CISA", "AUDITEX", "--same-input", "--out", "OUT"],
    ["CISA", "--out", "OUT"],
    ["CISA", "AUDITEX"],
])
def test_parser_refuses_abbreviations_and_ambiguous_inputs(tmp_path, argv):
    names = {"CISA": str(GEAR), "AUDITEX": str(M365_ASSESSMENT), "OUT": str(tmp_path / "out")}
    with pytest.raises(SystemExit) as exc:
        parity.main([names.get(item, item) for item in argv])
    assert exc.value.code == 2
    assert not (tmp_path / "out").exists()


def test_process_exit_code_and_stderr_on_malformed_input(tmp_path):
    source = tmp_path / "SENTINEL-DETAILS-TEXT.json"
    source.write_text('{"MetaData": {}, "Results": {"AAD": [{"Controls": [{"Control ID": "MS.AAD.7.1v1", '
                      '"Result": "SENTINEL-DETAILS-TEXT"}]}]}}', encoding="utf-8")
    proc = subprocess.run([sys.executable, "-B", str(SCRIPT), str(source), str(M365_ASSESSMENT),
                           "--out", str(tmp_path / "out")], capture_output=True, text=True, timeout=120)
    assert (proc.returncode, proc.stdout, proc.stderr) == (2, "", FIXED["cisa_value"])


def test_divergence_map_is_valid_and_cites_its_rows():
    data = json.loads(parity.DIVERGENCE_FILE.read_text(encoding="utf-8"))
    all_entries = parity.load_divergences()
    assert all_entries == data["entries"]
    legacy = {"gws-design", "m365-spec", "output-contract"}
    followup = {"m365-followup"}
    # Parity triage waves (plan D11, D12) each add a source of their own ("parity-<slice>" or
    # "parity-triage-<product>") with D ids from 2000 up and a kind; the legacy pins below judge the original sources only.
    assert legacy <= set(data["sources"]) and all(s.startswith("parity-") for s in set(data["sources"]) - legacy - followup)
    for entry in (e for e in all_entries if e["cite"].split(" ")[0] not in legacy | followup):
        assert "kind" in entry
    entries = [e for e in all_entries if e["cite"].split(" ")[0] in legacy]
    gws = [e for e in entries if e["policy_id"].startswith("GWS.")]
    m365 = [e for e in entries if e["policy_id"].startswith("MS.")]
    for source in set(data["sources"]) - legacy - followup:
        mine = [e for e in all_entries if e["cite"].split(" ")[0] == source]
        assert mine and {e["id"] for e in mine} == set(data["rows"][source])
        assert all(e["cite"] == f"{source} {e['id']}" and int(e["id"][1:]) >= 2000 for e in mine)
    assert [e for e in all_entries if e["cite"] == "m365-followup D113"] == [{
        "auditex": ["not_assessed"], "cisa": ["pass"], "cite": "m365-followup D113", "id": "D113",
        "policy_id": policy, "reason_codes": ["data_unusable_item_value"]} for policy in (
            "MS.AAD.7.4v1", "MS.AAD.7.5v1", "MS.AAD.7.6v1", "MS.AAD.7.7v1", "MS.AAD.7.8v1", "MS.AAD.7.9v1")]
    assert set(data["rows"]["m365-followup"]) == {"D113"}
    assert {e["cite"].split(" ")[0] for e in gws} == {"gws-design", "output-contract"}
    assert {e["cite"].split(" ")[0] for e in m365} == {"m365-spec"}
    # D10 (Error against section_not_collected) is neither_decided by construction and needs no entry.
    assert {e["id"] for e in gws} == {f"D{n}" for n in (*range(1, 25), 26, 27)} - {"D10"}
    assert set(data["rows"]) == set(data["sources"])
    assert set(data["rows"]["m365-spec"]) == {e["id"] for e in m365}
    assert all(isinstance(text, str) and text.strip() for block in data["rows"].values() for text in block.values())
    assert set(data["conditions"]) == {e["condition"] for e in all_entries if "condition" in e} == set(parity.CONDITIONS)
    assert set(data["rows"]["gws-design"]) == {f"D{n}" for n in range(1, 23)}
    assert set(data["rows"]["output-contract"]) == {"D23", "D24", "D26", "D27"}
    for entry in gws:
        number = int(entry["id"][1:])
        source = "output-contract" if number >= 23 else f"gws-design {'8.3' if number <= 10 else '8.3a'}"
        assert entry["cite"] == f"{source} {entry['id']}"
    # The cited output-contract rows exist in its ScubaGoggles divergence table.
    contract = (ROOT / "docs" / "reference" / "output-contract.md").read_text(encoding="utf-8")
    for did in data["rows"]["output-contract"]:
        assert f"\n| {did} | " in contract
    assert [(e["policy_id"], e["cisa"], e["auditex"], e["reason_codes"]) for e in gws if e["id"] in {"D23", "D24"}] == [
        ("GWS.COMMONCONTROLS.6.1v1", ["pass"], ["not_met"], ["admin_uses_external_sso"]),
        ("GWS.GMAIL.14.1v1", ["pass"], ["not_met"], ["unit_violates"]),
        ("GWS.GMAIL.14.1v1", ["pass"], ["not_assessed"], ["data_unusable_setting_value"]),
    ]
    gws_ids = set(json.loads((ROOT / "configs" / "scuba-gws-value-rules.json").read_text())["policy_ids"])
    m365_ids = set(json.loads((ROOT / "configs" / "scuba-policy-sections.json").read_text())["policies"])
    assert {e["policy_id"] for e in gws} <= gws_ids
    assert {e["policy_id"] for e in m365} <= m365_ids
    pinned = {e["policy_id"]: e for e in gws if e["id"] in {"D4", "D5", "D6", "D9", "D20"}}
    assert pinned["GWS.GMAIL.7.5v1"]["cisa"] == ["fail", "pass"]
    assert pinned["GWS.COMMONCONTROLS.1.4v1"] == {
        "auditex": ["not_met"], "cisa": ["pass"], "cite": "gws-design 8.3 D5", "id": "D5",
        "policy_id": "GWS.COMMONCONTROLS.1.4v1"}


@pytest.mark.parametrize(("policy_id", "cisa", "auditex", "reason", "expected"), [
    # LIVE-FIX-3: D23 and D24 from the output contract are documented, each scoped to its reason codes.
    ("GWS.GMAIL.14.1v1", "pass", "not_met", "unit_violates", ["D23"]),
    ("GWS.GMAIL.14.1v1", "pass", "not_assessed", "data_unusable_setting_value", ["D11", "D12", "D23"]),
    ("GWS.GMAIL.14.1v1", "fail", "not_assessed", "data_unusable_setting_value", ["D11"]),
    ("GWS.GMAIL.14.1v1", "no_events", "not_met", "unit_violates", []),
    ("GWS.GMAIL.13.1v1", "pass", "not_assessed", "data_unavailable_unit_without_event", ["D26"]),
    ("GWS.COMMONCONTROLS.10.1v1", "pass", "not_met", "unit_violates", ["D27"]),
    # LIVE-FIX-5 M2: D24's not_assessed answers are never labelled D24, as each reason code also stands for an unrelated
    # data gap: an unprovable role holder answers user_read_incomplete like any incomplete user or role read (review P1
    # M1), an unplaceable named admin answers org_unit_lineage (W08).
    # Refused role reads remain data gaps; only a proven zero count carries D3002.
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed", "data_unusable_super_admin_count", ["D3002"]),
    ("GWS.COMMONCONTROLS.6.1v1", "fail", "not_assessed", "data_unusable_super_admin_count", ["D3002"]),
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed", "data_unavailable_user_read_incomplete", []),
    ("GWS.COMMONCONTROLS.6.1v1", "fail", "not_assessed", "data_unavailable_user_read_incomplete", []),
    ("GWS.COMMONCONTROLS.6.2v1", "fail", "not_assessed", "data_unusable_super_admin_count", ["D3002"]),
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed", "data_unavailable_org_unit_lineage", []),
    # An unplaceable org unit (D3302) is documented against a deciding ScubaGoggles: the engine cannot place the scope.
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed", "data_unusable_section_shape", ["D3302"]),
    ("GWS.COMMONCONTROLS.6.1v1", "fail", "not_assessed", "data_unusable_section_shape", ["D3302"]),
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_met", "admin_uses_external_sso", ["D24"]),
    ("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed", "data_unavailable_sso_read_incomplete", []),
    ("GWS.COMMONCONTROLS.6.1v1", "fail", "met", "admins_use_google_sign_in", []),
])
def test_output_contract_divergences_match_only_their_cases(policy_id, cisa, auditex, reason, expected):
    found = parity.matching_divergences(parity.load_divergences(), policy_id, cisa, auditex, reason)
    assert found == expected
    if expected:
        assert parity.categorise(cisa, auditex, found) == "documented_divergence"
    elif auditex == "not_assessed" and cisa in {"pass", "fail"}:
        assert parity.categorise(cisa, auditex, found) == "auditex_not_assessed"


def test_a_refused_role_read_against_a_scubagoggles_pass_is_not_the_zero_super_admin_divergence():
    """P1 fix check: two super admins, a complete OU tree and a refused role read make CC 6.1 answer
    user_read_incomplete (test_gws_scuba_projection, review P1 M1); against a ScubaGoggles Pass that is an Auditex
    not_assessed, not D3002, whose text describes a read with zero super admins."""
    entries = parity.load_divergences()
    assert parity.classify("GWS.COMMONCONTROLS.6.1v1", "pass", "not_assessed",
                           "data_unavailable_user_read_incomplete", entries) == ("auditex_not_assessed", [])
    assert parity.classify("GWS.COMMONCONTROLS.6.2v1", "fail", "not_assessed",
                           "data_unusable_super_admin_count", entries) == ("documented_divergence", ["D3002"])
    assert [e["policy_id"] for e in entries if e["id"] == "D3002"] == ["GWS.COMMONCONTROLS.6.1v1", "GWS.COMMONCONTROLS.6.2v1"]


@pytest.mark.parametrize("bad", [
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["Pass"], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "elsewhere D4", "cisa": ["pass"], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D5", "cisa": ["pass"], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["ok"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["met"],
     "reason_codes": []},
    {"policy_id": "x", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": [], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["met"],
     "note": "extra"},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["met"],
     "condition": "whatever"},
    # Review low finding: wrong item and container types raised TypeError instead of the fixed error.
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": [{}], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": [[]]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass"], "auditex": ["met"],
     "reason_codes": 1},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": "pass", "auditex": ["met"]},
    # An undifferentiated "not decided" would let an Error row match a D row.
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["not_decided"],
     "auditex": ["met"]},
    # An Error row is documentable only as an upstream bug: no kind, intended and not_expressible all refuse it.
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["error"], "auditex": ["met"]},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["error"], "auditex": ["met"],
     "kind": "intended"},
    {"policy_id": "GWS.GMAIL.7.5v1", "id": "D4", "cite": "gws-design 8.3 D4", "cisa": ["pass", "error"],
     "auditex": ["met"], "kind": "not_expressible"},
])
def test_a_tampered_divergence_map_is_refused(tmp_path, bad):
    path = tmp_path / "map.json"
    path.write_text(json.dumps({"schema_version": 1, "sources": {"gws-design": "x"}, "entries": [bad]}),
                    encoding="utf-8")
    with pytest.raises(parity.ParityError) as exc:
        parity.load_divergences(path)
    assert str(exc.value) == "the divergence map is invalid"


def test_the_replay_kit_pins_the_files_of_this_checkout():
    """The acceptance replay is not part of the normal suite. A new divergence entry without its pin stops it before the
    first vector."""
    from scripts.value_rule_replay_kit import SOURCES, _payloads

    assert set(_payloads(SOURCES)) == set(SOURCES)
