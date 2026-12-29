"""Google assessment wire, dispatch and privacy regression tests."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from test_gws_scuba_projection import (
    CUSTOMER,
    _policy,
    dns_only,
    good_domain,
    load,
    replay,
    write,
)

from auditex.cli import main
from auditex.google_workspace.scuba_projection import SECTIONS, project_gws_run
from auditex.report_policies import _load_policy_section
from auditex.rule_assessment import assess_run
from azure_tenant_audit.scuba_assessment import (
    GWS_BASELINE,
    M365_BASELINE,
    derive_explainer,
    policy_catalogue,
    validate_assessment,
    value_rule_verdict,
)
from azure_tenant_audit.value_rules import gws

pytest_plugins = ("test_gws_scuba_projection",)
SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "schemas/model_assessment.schema.json").read_text())
POLICY = "GWS.GMAIL.4.1v1"
DMARC = "v=DMARC1; p=reject; rua=mailto:reports@example.com"


def test_google_assessment_writes_only_the_public_rule_answer(bundle: Path) -> None:
    dns_only(bundle, good_domain(dmarc={
        "query_name": "_dmarc.example.com", "inherited": False, "records": [DMARC],
    }))
    before = {path: path.read_bytes() for path in bundle.rglob("*") if path.is_file()}
    assert "v=DMARC1" in json.dumps(project_gws_run(bundle)["gws_dns"])
    assert main(["assess", str(bundle), "--policies", POLICY]) == 0
    result = load(bundle, "model_assessment.json")
    assert result["schema_version"] == "2026-11-27"
    assert result["baseline"] == "cisa-scubagoggles-v1.1.0"
    assert result["scope_post_check"] == {"status": "not_applicable"}
    assert result["totals"] == {
        "answered": 1, "unknown": 0, "invalid": 0, "skipped": 0, "rule_answered": 1, "scope_narrowed": 0,
    }
    assert result["projection"]["sections"]["gws_dns"]["status"] == "projected"
    assert set(result["projection"]["sections"]["gws_dns"]) == {"status", "reason", "source"}
    [row] = result["policies"]
    assert row["policy_id"] == POLICY
    assert row["rule_precheck"]["class"] == "value_rule"
    assert row["rule_precheck"]["reason_code"] == "no_domain_violates"
    assert row["claims"] == [
        {"id": "requirement_met", "status": "confirmed", "value": True, "evidence_ids": ["e0", "e1"]},
        {"id": "policy_criticality", "status": "confirmed", "value": "SHALL", "evidence_ids": ["e0"]},
    ]
    assert row["explainer"]["evidence_refs"] == ["e0", "e1"]
    assert row["explainer"] == derive_explainer(row)
    assert _load_policy_section(bundle, {"run_id": "synthetic"})[0] == [
        {"policy_id": POLICY, "verdict": "met", "explainer": row["explainer"]},
    ]
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    jsonschema.validate(result, SCHEMA)
    validate_assessment(result)
    after = {path: path.read_bytes() for path in bundle.rglob("*") if path.is_file()}
    new = after.pop(bundle / "model_assessment.json")
    assert after == before
    for value in ("v=DMARC1", "mailto:", "reports@example.com", CUSTOMER):
        assert value.encode() not in new


def test_a_log_based_answer_as_2026_12_1_wrote_it_still_validates(tmp_path: Path) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    result = assess_run(tmp_path, policies=["GWS.ASSUREDCONTROLS.2.1v1"])
    [row] = result["policies"]
    row.pop("explainer", None)
    row["rule_precheck"].update(
        cell="no_unit_violates", reason_code="no_unit_violates", section=["gws_tenant", "gws_setting_events"],
        reason_text="Requirement met: the top-level unit has a logged setting change for every setting this policy "
                    "reads, and the last change for every unit is compliant.")
    row.update(limitations=[], recommendations=[])
    row["claims"][0].update(status="confirmed", value=True, evidence_ids=["e0", "e1", "e2"])
    row["comparison"]["model_status"] = "pass"
    result["totals"].update(answered=1, unknown=0)
    validate_assessment(result)
    row["rule_precheck"]["reason_text"] = "Requirement met: every unit is compliant."
    with pytest.raises(ValueError, match="cell or reason"):
        validate_assessment(result)


def test_a_manual_check_as_2026_12_1_wrote_it_still_validates(tmp_path: Path) -> None:
    """The text said that no API exposes the setting. Google's Policy API returns some of them."""
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    result = assess_run(tmp_path, policies=["GWS.MEET.6.3v1"])
    [row] = result["policies"]
    assert "no read-only" not in json.dumps(result) and "ScubaGoggles v1.1.0 marks this policy" in row["rule_precheck"]["reason_text"]
    row.pop("explainer", None)
    row["rule_precheck"]["reason_text"] = (
        "Data unavailable: no read-only Google Workspace API exposes this setting; check it by hand in the Admin console "
        "against the baseline text.")
    validate_assessment(result)
    row["rule_precheck"]["reason_text"] = "Data unavailable: no API exposes this setting."
    with pytest.raises(ValueError, match="cell or reason"):
        validate_assessment(result)


GEMINI_MANUAL_TEXTS = (
    "Data unavailable: ScubaGoggles v1.1.0 marks this policy for a manual check and Auditex has no rule for it; check "
    "it by hand in the Admin console against the baseline text.",
    "Data unavailable: no read-only Google Workspace API exposes this setting; check it by hand in the Admin console "
    "against the baseline text.")


def _as_saved_manual_check(result: dict, text: str) -> dict:
    """The row exactly as the ``manual_only`` rule wrote it, before issue 304 gave the policy a setting rule."""
    [row] = result["policies"]
    pid = row["policy_id"]
    row.update(
        claims=[{"id": "requirement_met", "status": "unknown", "value": None, "evidence_ids": ["e0", "e1"]},
                {"id": "policy_criticality", "status": "confirmed", "value": "SHALL", "evidence_ids": ["e0"]}],
        limitations=["evidence_unusable"], recommendations=["review_policy_against_baseline_text"],
        rule_precheck={"class": "value_rule", "rule_id": f"{pid}.manual_only", "section": ["gws_tenant"],
                       "field": None, "value": None, "cell": "manual_check",
                       "reason_code": "data_unavailable_manual_check", "reason_text": text},
        explainer={"explanation": f"Saved explanation. {text}",
                   "remediation_steps": ["Check the setting by hand in the Admin console against the baseline."],
                   "evidence_refs": ["e0", "e1"]})
    return result


@pytest.mark.parametrize("text", GEMINI_MANUAL_TEXTS, ids=["2026-12-25", "2026-12-1"])
@pytest.mark.parametrize("policy", ["GWS.GEMINI.3.1v1", "GWS.GEMINI.3.2v1", "GWS.GEMINI.4.1v1"])
def test_a_saved_gemini_manual_check_still_validates(tmp_path: Path, policy: str, text: str) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    result = _as_saved_manual_check(assess_run(tmp_path, policies=[policy]), text)
    validate_assessment(result)
    # Only the released answer is accepted: not another text, verdict or policy under the old rule id.
    row = result["policies"][0]
    for change in ({"reason_text": "Data unavailable: no API exposes this setting."},
                   {"rule_id": "GWS.MEET.6.3v1.manual_only"}, {"reason_code": "no_unit_violates"}):
        broken = json.loads(json.dumps(result))
        broken["policies"][0]["rule_precheck"].update(change)
        with pytest.raises(ValueError):
            validate_assessment(broken)
    row["claims"][0].update(status="confirmed", value=True)
    with pytest.raises(ValueError):
        validate_assessment(result)


def test_a_setting_policy_never_takes_a_manual_answer(tmp_path: Path) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    result = _as_saved_manual_check(assess_run(tmp_path, policies=["GWS.MEET.3.1v1"]), GEMINI_MANUAL_TEXTS[0])
    with pytest.raises(ValueError):
        validate_assessment(result)


@pytest.mark.parametrize("bounds,reason,verdict", [
    pytest.param([], None, "met", id="google-defaults"),
    pytest.param(["--projection-max-items", "40"], "oversize", "not_assessed", id="explicit-items"),
    pytest.param(["--projection-max-chars", "12000"], "oversize", "not_assessed", id="explicit-chars"),
])
def test_assess_cli_budgets_for_300_google_policy_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bounds: list[str], reason: str | None, verdict: str,
) -> None:
    groups = [{"id": f"group{i:03d}", "email": f"group{i:03d}@example.com"} for i in range(299)]
    password = {"minimumLength": 16}
    run = replay(tmp_path, [
        _policy("security.password", password),
        *(_policy("security.password", password, group=group["id"], order=2) for group in groups),
    ], groups=groups)

    assert main(["assess", str(run), *bounds]) == 0
    capsys.readouterr()
    assessment = load(run, "model_assessment.json")
    section = assessment["projection"]["sections"]["gws_policies"]
    assert section["status"] == ("projected" if reason is None else "not_collected")
    assert section["reason"] == reason
    row = next(row for row in assessment["policies"] if row["policy_id"] == "GWS.COMMONCONTROLS.5.3v1")
    assert value_rule_verdict(row) == verdict


@pytest.mark.parametrize("mutation", [
    "missing_baseline", "missing_scope", "section_payload", "unsafe_source", "integer_redaction_flag",
])
def test_google_schema_refuses_invalid_metadata(tmp_path: Path, mutation: str) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    result = assess_run(tmp_path, policies=[POLICY])
    if mutation == "missing_baseline":
        del result["baseline"]
    elif mutation == "missing_scope":
        del result["scope_post_check"]
    elif mutation == "integer_redaction_flag":
        result["projection"]["redaction"]["enabled"] = 1
    else:
        dns = result["projection"]["sections"]["gws_dns"]
        if mutation == "section_payload":
            dns["records"] = [DMARC]
        else:
            dns["source"] = ["raw/../private.json"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(result, SCHEMA)
    with pytest.raises(ValueError):
        validate_assessment(result)


def _google_assessment(root: Path) -> dict:
    write(root, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    return assess_run(root, policies=[POLICY])


def _m365_assessment(root: Path) -> dict:
    write(root, "run-manifest.json", {"run_id": "m365"})
    result = assess_run(root, policies=["MS.POWERBI.1.1v1"])
    result.update(schema_version="2026-11-27", baseline=M365_BASELINE)
    return result


def _refused_by_schema_and_validator(result: dict) -> None:
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(SCHEMA).validate(result)
    with pytest.raises(ValueError):
        validate_assessment(result)


def test_schema_names_the_google_sections_of_the_catalogue() -> None:
    sections = SCHEMA["$defs"]["gws_projection"]["properties"]["sections"]
    catalogue = {s for policy in policy_catalogue(GWS_BASELINE)["policies"].values() for s in policy["sections"]}
    assert set(sections["properties"]) == set(sections["required"]) == set(SECTIONS) == catalogue


def test_schema_requires_exactly_the_google_sections(tmp_path: Path) -> None:
    result = _google_assessment(tmp_path)
    complete = result["projection"]["sections"]
    for order in (sorted(complete), sorted(complete, reverse=True)):
        result["projection"]["sections"] = {name: complete[name] for name in order}
        jsonschema.Draft202012Validator(SCHEMA).validate(result)
        validate_assessment(result)
    for sections in (
        {}, *({k: v for k, v in complete.items() if k != name} for name in SECTIONS),
        {**complete, "gws_unknown": complete["gws_dns"]},
    ):
        result["projection"]["sections"] = sections
        _refused_by_schema_and_validator(result)


def test_schema_binds_policy_ids_to_the_baseline(tmp_path: Path) -> None:
    google, m365 = _google_assessment(tmp_path / "google"), _m365_assessment(tmp_path / "m365")
    google_rows, m365_rows = google["policies"], m365["policies"]
    for result, own, foreign in ((google, google_rows, m365_rows), (m365, m365_rows, google_rows)):
        jsonschema.Draft202012Validator(SCHEMA).validate(result)
        validate_assessment(result)
        for rows in (foreign, own + foreign, foreign + own):
            result["policies"] = rows
            _refused_by_schema_and_validator(result)


def test_gws_row_is_refused_in_an_explicit_m365_baseline(tmp_path: Path) -> None:
    google = tmp_path / "google"
    write(google, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    gws_result = assess_run(google, policies=[POLICY])
    write(tmp_path, "run-manifest.json", {"run_id": "m365"})
    m365 = assess_run(tmp_path, policies=["MS.POWERBI.1.1v1"])
    m365.update(schema_version="2026-11-27", baseline="cisa-scuba-m365-v3.9.1")
    validate_assessment(m365)
    m365["policies"] = gws_result["policies"]
    with pytest.raises(ValueError, match="policy does not match baseline"):
        validate_assessment(m365)


@pytest.mark.parametrize("platform,selection", [
    ("google_workspace", "MS.POWERBI.1.1v1"),
    ("google_workspace", "GWS.GMAIL.4.1v1,MS.POWERBI.1.1v1"),
    ("m365", "GWS.GMAIL.4.1v1"),
    ("m365", "MS.POWERBI.1.1v1,GWS.GMAIL.4.1v1"),
    ("google_workspace", "GWS.GMAIL.4.1v1,GWS.GMAIL.4.1v1"),
])
def test_cli_refuses_foreign_and_duplicate_policy_selections(tmp_path: Path, platform: str, selection: str) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "sample", "platform": platform})
    assert main(["assess", str(tmp_path), "--policies", selection]) == 2
    assert not (tmp_path / "model_assessment.json").exists()


def test_cli_refuses_an_ambiguous_manifest(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "run-manifest.json").write_text(
        '{"run_id":"sample","platform":"google_workspace","platform":"m365"}')
    assert main(["assess", str(tmp_path)]) == 2
    assert capsys.readouterr().err == "Assessment failed: Run manifest is not valid JSON\n"
    assert not (tmp_path / "model_assessment.json").exists()


def test_unimplemented_rule_is_an_uncovered_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "run-manifest.json", {"run_id": "google", "platform": "google_workspace"})
    monkeypatch.setattr(gws, "assess", lambda *_: None)
    result = assess_run(tmp_path, policies=[POLICY])
    [row] = result["policies"]
    assert row["reason"] == "rule_not_implemented"
    assert row["validation_status"] == "unknown"
    assert "rule_precheck" not in row
    assert result["totals"]["rule_answered"] == 0


@pytest.mark.parametrize("contents", ["null", "[]", '"DMARC"', "{"])
def test_malformed_dns_input_abstains(bundle: Path, contents: str) -> None:
    (bundle / "normalized/google_dns_posture.json").write_text(contents)
    [row] = assess_run(bundle, policies=[POLICY])["policies"]
    assert row["rule_precheck"]["cell"] == "section_not_collected"
    assert row["claims"][0] == {
        "id": "requirement_met", "status": "unknown", "value": None, "evidence_ids": ["e0", "e1"],
    }
