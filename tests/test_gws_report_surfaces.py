"""Google Workspace SCuBA answers in reports, the customer pack and the local answer (M13 L16, design section 9.3).

Synthetic runs only: the shipped Google sample replayed offline, and hand-written assessment rows. Expected texts are
literals copied from the shipped catalogues, never computed by the code under test.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_gws_scuba_projection import dns_only, good_domain

from auditex import local_answer as la
from auditex.answer_digest import DigestError, build_digest, digest_from_assessment
from auditex.cli import main
from auditex.google_workspace.run import run_google_offline
from auditex.mcp_registry import TOOL_REGISTRY
from auditex.report_exports import _render_csv
from auditex.report_html import _render_html, _render_policy_explanations_html
from auditex.report_markdown import (
    _append_policy_explanations_markdown,
    _render_markdown,
)
from auditex.report_policies import _load_policy_section
from auditex.report_render import _render_json
from auditex.reporting import preview_report, write_enterprise_handoff_pack
from auditex.rule_assessment import assess_run
from azure_tenant_audit.scuba_assessment import validate_assessment

pytest_plugins = ("test_gws_scuba_projection",)

REPO = Path(__file__).resolve().parents[1]
GWS_TITLE = "CISA SCuBA Google Workspace (ScubaGoggles v1.1.0)"
GWS = "cisa-scubagoggles-v1.1.0"
DMARC_POLICY = "GWS.GMAIL.4.1v1"
DMARC_REQUIREMENT = ("A DMARC policy SHALL be published at the full domain or the second-level domain for all Google "
                     "Workspace domains, including user alias domains.")
DMARC_MET = "Requirement met: every domain the policy covers meets it."
DMARC_NOT_MET = "Requirement not met: at least one domain the policy covers does not meet it."
DMARC_STEP = ("Correct the failing domain's SPF TXT, DKIM selector or DMARC TXT (at _dmarc) record at its DNS host; "
              "generate DKIM keys in the Admin console, then publish them in DNS.")
NO_RULE = "Not assessed: Auditex has no rule for this policy yet."
M365_MET = "Requirement met: a Conditional Access policy meets every condition."


@pytest.mark.parametrize("codepoint", [*range(0x20), *range(0x7f, 0xa0), 0x61c, 0x200b, 0x200c, 0x200d,
                                      0x200e, 0x200f, *range(0x202a, 0x202f), 0x2060,
                                      *range(0x2066, 0x206a), 0xfeff])
def test_group_name_controls_are_visible_on_report_surfaces(codepoint: int) -> None:
    name = f"Group{chr(codepoint)}Name"
    sections = {"findings": [{"id": "group", "title": name}]}
    expected = f"U+{codepoint:04X}"
    for render in (_render_html, _render_csv, _render_markdown):
        output = render(sections)
        assert expected in output
        assert name not in output
    assert json.loads(_render_json(sections))["sections"]["findings"][0]["title"] == name


def test_display_escapes_are_literal_and_apply_in_structured_fields() -> None:
    sections = {"findings": [{"id": "group", "title": "A\u202eB\u200bC",
                              "affected_objects": ["A\x00B\u202eC"]}],
                "limitations": [{"message": "A\x00B\u202eC"}]}
    assert "A&lt;U+202E&gt;B&lt;U+200B&gt;C" in _render_html(sections)
    assert "A&lt;U+202E>B&lt;U+200B>C" in _render_markdown(sections)
    assert "A<U+202E>B<U+200B>C" in _render_csv(sections)
    assert "A&lt;U+0000&gt;B&lt;U+202E&gt;C" in _render_html(sections)
    assert "A<U+0000>B<U+202E>C" in _render_csv(sections)


@pytest.mark.parametrize("codepoint", [0xE0041, 0x2063, 0x2028, 0x115F, 0x3164, 0xFE0F])
def test_additional_invisible_characters_are_visible(codepoint: int) -> None:
    sections = {"findings": [{"id": "group", "title": f"A{chr(codepoint)}B"}]}
    for render in (_render_html, _render_csv, _render_markdown):
        output = render(sections)
        assert f"U+{codepoint:04X}" in output
        assert chr(codepoint) not in output


def test_html_preserves_formatter_and_multiline_text_newlines() -> None:
    sections = {"summary": {"nested": {"value": "A\u202eB"}},
                "limitations": [{"message": "A\u202eB"}],
                "local_answer": {"text": "first\nsecond\u202e"}}
    output = _render_html(sections)
    assert '<h2>Limitations</h2><table class="register" tabindex="0">' in output
    assert ('<th scope="row">nested</th><td><table class="register register-facts"><tbody>'
            '<tr><th scope="row">value</th><td>A&lt;U+202E&gt;B</td></tr></tbody></table></td>') in output
    assert '<h2>Local answer</h2><pre>first\nsecond&lt;U+202E&gt;</pre>' in output
    assert "U+000A" not in output
    row = {"policy_id": "MS.AAD.1.1v1", "verdict": "not_met",
           "explainer": {"explanation": "Fix it.", "remediation_steps": ["first\nsecond\u202e"]}}
    assert '<li>first\nsecond&lt;U+202E&gt;</li>' in _render_policy_explanations_html([row])


def test_structured_keys_that_resemble_escapes_are_both_retained() -> None:
    sections = {"executive_summary": {"nested": {"A\u202e": "hidden-row", "A<U+202E>": "shown-row"}},
                "findings": [{"id": "x", "affected_objects": {"A\u202e": "hidden-row",
                                                               "A<U+202E>": "shown-row"}}]}
    for render in (_render_html, _render_csv, _render_markdown):
        output = render(sections)
        assert "hidden-row" in output
        assert "shown-row" in output


def test_literal_escape_marker_in_a_label_renders_differently_from_the_real_control() -> None:
    """Review 2.1.3 finding 8: a label holding the text ``<U+202E>`` must not read the same as one holding U+202E."""
    literal = {"findings": [{"id": "x", "title": "Label <U+202E>"}]}
    actual = {"findings": [{"id": "x", "title": "Label \u202e"}]}
    assert "Label &lt;U+003C&gt;U+202E&gt;" in _render_html(literal)
    assert "Label &lt;U+202E&gt;" in _render_html(actual)
    assert "Label &lt;U+003C&gt;" not in _render_html(actual)
    assert "Label <U+003C>U+202E>" in _render_csv(literal)
    assert "Label <U+202E>" in _render_csv(actual)
    assert "Label <U+003C>" not in _render_csv(actual)
    assert "Label &lt;U+003C>U+202E>" in _render_markdown(literal)
    assert "Label &lt;U+202E>" in _render_markdown(actual)
    assert "Label &lt;U+003C>" not in _render_markdown(actual)
    # Structured values and keys are escaped once, not twice, and ordinary non-ASCII text stays readable.
    nested = {"executive_summary": {"nested": {"K<U+202E>": "V<U+202E>", "K\u202e": "Zo\u00eb"}},
              "findings": [{"id": "x", "affected_objects": {"K<U+202E>": "V<U+202E>", "K\u202e": "Zo\u00eb"}}]}
    assert 'K<U+003C>U+202E>"": ""V<U+003C>U+202E>' in _render_csv(nested)
    assert 'K<U+202E>"": ""Zo\\u00eb' in _render_csv(nested)
    # A nested value reads as labelled groups (a pair per line), not one JSON string; each piece is escaped once.
    assert "K&lt;U+003C>U+202E>: V&lt;U+003C>U+202E><br>K&lt;U+202E>: Zo\u00eb" in _render_markdown(nested)
    assert "U+003C>U+003C" not in _render_markdown(nested)
    assert ('<tr><th scope="row">K&lt;U+003C&gt;U+202E&gt;</th><td>V&lt;U+003C&gt;U+202E&gt;</td></tr>'
            '<tr><th scope="row">K&lt;U+202E&gt;</th><td>Zo\u00eb</td></tr>') in _render_html(nested)
    assert "Zo\u00eb Caf\u00e9" in _render_html({"findings": [{"id": "x", "title": "Zo\u00eb Caf\u00e9"}]})


@pytest.fixture(scope="module")
def google_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The shipped synthetic Google sample replayed offline and assessed against all 138 ScubaGoggles policies."""
    out = tmp_path_factory.mktemp("gws-report")
    assert run_google_offline(sample_path=REPO / "examples/google_workspace_sample.json", out=out, tenant_name="ci",
                              run_name="google", domain="example.com", customer_id=None,
                              as_of=datetime(2026, 11, 11, tzinfo=UTC)) == 0
    [run] = [path for path in out.iterdir() if path.is_dir()]
    assert main(["assess", str(run)]) == 0
    assessment = json.loads((run / "model_assessment.json").read_text())
    assert assessment["baseline"] == GWS and len(assessment["policies"]) == 138
    assert sum("explainer" in row for row in assessment["policies"]) == 138
    return run


@pytest.mark.parametrize("profile", ["local", "shareable", "customer_pack"])
@pytest.mark.parametrize("fmt", ["md", "html"])
def test_gws_explanations_render_under_the_scubagoggles_title(google_run: Path, fmt: str, profile: str) -> None:
    output = preview_report(run_dir=str(google_run), format_name=fmt, profile=profile)
    assert "policy_explanations" in output["sections"]
    content = output["content"]
    heading = f"## {GWS_TITLE}\n" if fmt == "md" else f"<section><h2>{GWS_TITLE}</h2>"
    assert content.count(heading) == 1
    assert "Policy explanations" not in content
    assert ("GWS\\.GMAIL\\.4\\.1v1" if fmt == "md" else "GWS.GMAIL.4.1v1") in content
    assert "What this means" in content


def test_gws_json_preview_keeps_the_row_contract(google_run: Path) -> None:
    rows = json.loads(preview_report(run_dir=str(google_run), format_name="json", profile="customer_pack")["content"]
                      )["sections"]["policy_explanations"]
    assessment = json.loads((google_run / "model_assessment.json").read_text())["policies"]
    assert all(set(row) == {"policy_id", "verdict", "explainer"} for row in rows)
    assert Counter(row["policy_id"] for row in rows) == Counter(row["policy_id"] for row in assessment)
    assert all(row["policy_id"].startswith("GWS.") for row in rows)


def test_customer_pack_report_carries_the_gws_section(google_run: Path, tmp_path: Path) -> None:
    write_enterprise_handoff_pack(google_run, tmp_path / "pack")
    report = (tmp_path / "pack" / "report.md").read_text()
    assert f"## {GWS_TITLE}\n" in report and "Policy explanations" not in report


M365_ROW = {"policy_id": "MS.AAD.1.1v1", "verdict": "not_met",
            "explainer": {"explanation": "Something is off.", "remediation_steps": ["Fix it."]}}


def test_m365_policy_section_renders_exactly_as_before() -> None:
    """Without a Google heading (every Microsoft 365 report) the section is byte for byte what it always was."""
    lines: list[str] = []
    _append_policy_explanations_markdown(lines, [M365_ROW])
    assert "\n".join(lines) == ("\n## Policy explanations\n\n### MS\\.AAD\\.1\\.1v1 - Not met\n\n**What this means**\n\n"
                                "Something is off\\.\n\n**What to do**\n\n1. Fix it\\.\n")
    assert _render_policy_explanations_html([M365_ROW]) == (
        "<section><h2>Policy explanations</h2><h3>MS.AAD.1.1v1 - Not met</h3><h4>What this means</h4>"
        "<p>Something is off.</p><h4>What to do</h4><ol><li>Fix it.</li></ol></section>")
    # A heading that is not the Google one changes nothing.
    for heading in (None, {}, {"title": "Policy explanations"}, {"title": GWS_TITLE.upper()}, ["title"]):
        assert _render_policy_explanations_html([M365_ROW], heading) == _render_policy_explanations_html([M365_ROW])


# --- Repair round (review M13-L16): admission, withheld evidence, redacted heading, coverage ----------------------

WITHHELD_DNS = "Data unavailable: required evidence section(s) not collected: gws_dns."
PARTIAL_REPORT = ("Partial: this report covers 1 of the 138 SCuBA Google Workspace checks in the shipped catalogue; "
                  "the other 137 are not in this report.")


@pytest.fixture
def dmarc_run(bundle: Path) -> Path:
    """A synthetic Google run with one completely read domain and a valid DMARC TXT record, assessed for
    GWS.GMAIL.4.1v1 only: the rules answer met."""
    dns_only(bundle, good_domain())
    assert main(["assess", str(bundle), "--policies", DMARC_POLICY]) == 0
    [row] = json.loads((bundle / "model_assessment.json").read_text())["policies"]
    assert row["claims"][0] == {"id": "requirement_met", "status": "confirmed", "value": True,
                                "evidence_ids": ["e0", "e1"]}
    return bundle


def _rewrite_assessment(run: Path, change) -> dict:
    path = run / "model_assessment.json"
    payload = json.loads(path.read_text())
    change(payload)
    sections = payload["projection"]["sections"].values()
    payload["limitations"] = [] if any(s["status"] == "projected" for s in sections) else ["projection_not_implemented"]
    validate_assessment(payload)          # the contradiction is schema-valid: only admission can catch it
    path.write_text(json.dumps(payload))
    return payload


def _withhold(name: str):
    def change(payload: dict) -> None:
        payload["projection"]["sections"][name] = {"status": "not_collected", "reason": "oversize",
                                                   "source": ["run-manifest.json"]}
    return change


def test_a_pass_from_withheld_dns_evidence_is_not_assessed(dmarc_run: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _rewrite_assessment(dmarc_run, _withhold("gws_dns"))
    [item] = build_digest(dmarc_run)["items"]
    assert item["verdict"] == "not_assessed"
    values = {value["name"]: (value["text"], value["source"]) for value in item["values"]}
    assert values["reason"] == (WITHHELD_DNS, "catalogue")
    assert _load_policy_section(dmarc_run, {"run_id": "synthetic"})[0][0]["verdict"] == "not_assessed"
    content = preview_report(run_dir=str(dmarc_run), format_name="md", profile="local")["content"]
    assert "GWS\\.GMAIL\\.4\\.1v1 - Not assessed" in content and " - Met" not in content
    monkeypatch.setattr(la, "runtime_version", lambda: None)
    answer = la.explain_run(dmarc_run)
    assert [entry["verdict"] for entry in answer["items"]] == ["not_assessed"]


def test_an_unrelated_withheld_section_keeps_the_dns_answer(dmarc_run: Path) -> None:
    _rewrite_assessment(dmarc_run, _withhold("gws_admins"))
    [item] = build_digest(dmarc_run)["items"]
    assert item["verdict"] == "met"
    assert {value["name"]: value["text"] for value in item["values"]}["reason"] == DMARC_MET


@pytest.mark.parametrize("manifest", [
    {"run_id": "synthetic", "platform": "m365"},
    {"run_id": "synthetic"},
])
def test_a_google_assessment_in_a_microsoft_run_is_refused(dmarc_run: Path, tmp_path: Path, manifest: dict,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    run = tmp_path / "m365"
    run.mkdir()
    (run / "run-manifest.json").write_text(json.dumps(manifest))
    (run / "model_assessment.json").write_bytes((dmarc_run / "model_assessment.json").read_bytes())
    with pytest.raises(DigestError, match="belongs to another run"):
        build_digest(run)
    assert _load_policy_section(run, manifest)[0] == []
    assert main(["explain", str(run)]) == 2
    assert "Met: 1" not in capsys.readouterr().out
    assert not (run / "local_answer.json").exists()


def test_a_microsoft_assessment_in_a_google_run_is_refused(tmp_path: Path) -> None:
    m365 = tmp_path / "m365"
    m365.mkdir()
    (m365 / "run-manifest.json").write_text('{"run_id":"synthetic"}')
    assess_run(m365, policies=["MS.POWERBI.1.1v1"])
    assert build_digest(m365)["catalogue"] == {"policies": 102, "assessed": 1}     # legacy: no baseline, no platform
    google = tmp_path / "google"
    google.mkdir()
    manifest = {"run_id": "synthetic", "platform": "google_workspace"}
    (google / "run-manifest.json").write_text(json.dumps(manifest))
    (google / "model_assessment.json").write_bytes((m365 / "model_assessment.json").read_bytes())
    with pytest.raises(DigestError, match="belongs to another run"):
        build_digest(google)
    assert _load_policy_section(google, manifest)[0] == []


def _run_with_user_named(root: Path, full_name: str) -> Path:
    """The shipped sample with one directory user given ``full_name``, assessed for GWS.GMAIL.4.1v1 only."""
    sample = json.loads((REPO / "examples/google_workspace_sample.json").read_text())
    [user] = [u for u in sample["google_directory"]["users"]["value"] if u["id"] == "u-user"]
    user["name"]["fullName"] = full_name
    (root / "sample.json").write_text(json.dumps(sample))
    runs = root / "runs"
    assert run_google_offline(sample_path=root / "sample.json", out=runs, tenant_name="ci", run_name="google",
                              domain="example.com", customer_id=None,
                              as_of=datetime(2026, 11, 11, tzinfo=UTC)) == 0
    [run] = [path for path in runs.iterdir() if path.is_dir()]
    assert main(["assess", str(run), "--policies", DMARC_POLICY]) == 0
    return run


@pytest.fixture(scope="module")
def masked_name_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The shipped sample with one directory user named "Gws Gmail", assessed for GWS.GMAIL.4.1v1 only."""
    return _run_with_user_named(tmp_path_factory.mktemp("gws-masked"), "Gws Gmail")


@pytest.mark.parametrize("profile", ["shareable", "customer_pack"])
def test_a_masked_policy_id_keeps_the_google_heading(masked_name_run: Path, profile: str) -> None:
    md = preview_report(run_dir=str(masked_name_run), format_name="md", profile=profile)["content"]
    html = preview_report(run_dir=str(masked_name_run), format_name="html", profile=profile)["content"]
    assert md.count(f"## {GWS_TITLE}\n") == 1 and "Policy explanations" not in md
    assert html.count(f"<section><h2>{GWS_TITLE}</h2>") == 1 and "Policy explanations" not in html


def test_the_customer_pack_keeps_the_google_heading_over_a_masked_id(masked_name_run: Path, tmp_path: Path) -> None:
    write_enterprise_handoff_pack(masked_name_run, tmp_path / "pack")
    report = (tmp_path / "pack" / "report.md").read_text()
    assert f"## {GWS_TITLE}\n\n{PARTIAL_REPORT}\n" in report and "Policy explanations" not in report


@pytest.mark.parametrize("fmt,expected", [
    ("md", f"## {GWS_TITLE}\n\n{PARTIAL_REPORT}\n\n### GWS\\.GMAIL\\.4\\.1v1 - Met\n"),
    ("html", f'<section><h2>{GWS_TITLE}</h2><p class="coverage-note">{PARTIAL_REPORT}</p><h3>GWS.GMAIL.4.1v1 - Met</h3>'),
])
def test_a_one_policy_google_report_states_its_coverage(dmarc_run: Path, fmt: str, expected: str) -> None:
    content = preview_report(run_dir=str(dmarc_run), format_name=fmt, profile="customer_pack",
                             include_sections=["policy_explanations"])["content"]
    assert content.count(expected) == 1


@pytest.mark.parametrize("fmt", ["md", "html"])
def test_a_full_google_report_has_no_partial_note(google_run: Path, fmt: str) -> None:
    content = preview_report(run_dir=str(google_run), format_name=fmt, profile="customer_pack",
                             include_sections=["policy_explanations"])["content"]
    assert "Partial:" not in content and "coverage-note" not in content


def test_gws_digest_builds_from_shipped_text_only(google_run: Path) -> None:
    digest = build_digest(google_run)
    assert digest["baseline"] == GWS
    assert digest["catalogue"] == {"policies": 138, "assessed": 138}
    assert len(digest["items"]) == 138
    # Every shipped text is marked catalogue; a rule's field and value stay tenant data, as for M365.
    assert {value["source"] for item in digest["items"] for value in item["values"]
            if value["name"] in ("check", "verdict", "severity", "requirement", "reason")} == {"catalogue"}
    assert {value["name"] for item in digest["items"] for value in item["values"]
            if value["source"] == "tenant"} <= {"field", "setting"}
    [dmarc] = [item for item in digest["items"] if item["policy_id"] == DMARC_POLICY]
    values = {value["name"]: value["text"] for value in dmarc["values"]}
    assert values["requirement"] == DMARC_REQUIREMENT and values["severity"] == "Shall"


def test_gws_local_answer_is_written_checked_and_reported(google_run: Path, tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil

    run = tmp_path / "run"
    shutil.copytree(google_run, run)
    monkeypatch.setattr(la, "runtime_version", lambda: None)
    answer = la.explain_run(run)
    assert answer["status"] == "fixed_text" and answer["counts"]["items"] == 138
    assert "Partial:" not in answer["text"]
    assert la.load_answer(run)["text"] == answer["text"]
    for fmt in ("md", "html"):
        output = preview_report(run_dir=str(run), format_name=fmt, profile="customer_pack")
        assert "local_answer" in output["sections"]
        assert "Local answer" in output["content"]


class Recorder:
    """A backend that records the system prompts and answers nothing (every item shows its fixed text)."""

    def __init__(self) -> None:
        self.systems: list[str] = []

    def answer(self, system: str, intro: str, jobs) -> list[str | None]:
        self.systems.append(system)
        return [None] * len(jobs)


def _gws_rows(*rows: tuple[str, str], severity: str = "SHALL") -> dict:
    policies = [{"policy_id": pid, "reason": "rule_precheck", "validation_status": "valid", "limitations": [],
                 "recommendations": [],
                 "claims": [{"id": "requirement_met", "status": "confirmed", "value": True, "evidence_ids": ["e0"]},
                            {"id": "policy_criticality", "status": "confirmed", "value": severity,
                             "evidence_ids": ["e0"]}],
                 "rule_precheck": {"class": "value_rule", "rule_id": f"{pid}.k", "section": ["gws_dns"],
                                   "field": None, "value": None, "cell": "c", "reason_code": "c",
                                   "reason_text": reason}}
                for pid, reason in rows]
    return {"run_id": "synthetic", "baseline": GWS, "policies": policies}


def test_prompts_name_the_platform_of_the_digest() -> None:
    gws = digest_from_assessment(_gws_rows((DMARC_POLICY, DMARC_MET)))
    m365 = digest_from_assessment({"run_id": "synthetic", "policies": []})
    recorder = Recorder()
    la.run_model(gws, recorder)
    item, summary = recorder.systems
    assert item.startswith("You choose what Auditex tells a user about one security check of their Google "
                           "Workspace tenant.\n")
    assert summary.startswith("You choose the opening of Auditex's answer for a whole audit run of a Google "
                              "Workspace tenant.\n")
    assert "Microsoft 365" not in item and "Microsoft 365" not in summary
    # The Microsoft 365 prompts are unchanged, word for word.
    assert la.item_system(m365) == la.item_system()
    assert la.item_system().startswith("You choose what Auditex tells a user about one security check of their "
                                       "Microsoft 365 tenant.\n")
    assert la.summary_system(m365) == la.SUMMARY_SYSTEM
    assert la.SUMMARY_SYSTEM.startswith("You choose the opening of Auditex's answer for a whole audit run of a "
                                        "Microsoft 365 tenant.\n")
    for other in (None, {}, {"baseline": "cisa-scuba-m365-v3.9.1"}, {"baseline": GWS.upper()}, ["baseline"]):
        assert la.item_system(other) == la.item_system()
        assert la.summary_system(other) == la.SUMMARY_SYSTEM


def test_gws_reasons_are_catalogue_text_only_for_their_own_policy() -> None:
    digest = digest_from_assessment(_gws_rows(
        (DMARC_POLICY, DMARC_MET),                       # the policy's own cell text
        ("GWS.CHAT.1.1v1", DMARC_MET),                   # another kind's text on a policy of a different kind
        ("GWS.GMAIL.2.1v1", M365_MET),                   # a Microsoft 365 cell text on a Google policy
        ("GWS.GMAIL.3.1v1", "Requirement met: trust me."),
        ("GWS.CALENDAR.1.1v1", NO_RULE),                 # a shared reason holds for every policy
        ("GWS.FAKE.1.1v1", NO_RULE),                     # an id outside the catalogue is tenant data
    ))
    sources = {item["policy_id"]: {value["name"]: value["source"] for value in item["values"]}
               for item in digest["items"]}
    assert sources[DMARC_POLICY]["reason"] == "catalogue"
    assert sources["GWS.CHAT.1.1v1"]["reason"] == "tenant"
    assert sources["GWS.GMAIL.2.1v1"]["reason"] == "tenant"
    assert sources["GWS.GMAIL.3.1v1"]["reason"] == "tenant"
    assert sources["GWS.CALENDAR.1.1v1"]["reason"] == "catalogue"
    assert sources["GWS.FAKE.1.1v1"] == {"check": "tenant", "verdict": "catalogue", "severity": "catalogue",
                                         "reason": "tenant"}
    assert digest["catalogue"] == {"policies": 138, "assessed": 5}
    [fake] = [item for item in digest["items"] if item["policy_id"] == "GWS.FAKE.1.1v1"]
    assert "requirement" not in {value["name"] for value in fake["values"]}


def test_gws_bank_holds_the_baseline_text_and_the_kind_step() -> None:
    from auditex.answer_digest import item_bank

    digest = digest_from_assessment(_gws_rows((DMARC_POLICY, DMARC_MET)))
    [item] = digest["items"]
    item = dict(item, verdict="not_met")
    bank = item_bank(item)
    assert bank["requirement"]["text"] == DMARC_REQUIREMENT
    assert bank["step-1"]["text"] == DMARC_STEP and "step-2" not in bank


def test_gws_partial_answer_names_the_google_catalogue(tmp_path: Path) -> None:
    (tmp_path / "run-manifest.json").write_text('{"run_id":"google","platform":"google_workspace"}')
    assess_run(tmp_path, policies=[DMARC_POLICY])
    digest = build_digest(tmp_path)
    assert digest["catalogue"] == {"policies": 138, "assessed": 1}
    answer = la.assemble_answer(digest, {}, None, model=None, runtime=None, reason="runtime_missing")
    assert answer["summary"]["text"].startswith(
        "Partial: this answer covers 1 of the 138 SCuBA Google Workspace checks in the shipped catalogue; the other "
        "137 are not in this answer.\n")


def test_m365_digest_and_partial_note_are_unchanged(tmp_path: Path) -> None:
    (tmp_path / "run-manifest.json").write_text('{"run_id":"synthetic"}')
    assess_run(tmp_path, policies=["MS.POWERBI.1.1v1"])
    digest = build_digest(tmp_path)
    assert set(digest) == {"digest_version", "run_id", "counts", "skipped", "catalogue", "items"}
    assert digest["catalogue"] == {"policies": 102, "assessed": 1}
    answer = la.assemble_answer(digest, {}, None, model=None, runtime=None, reason="runtime_missing")
    assert answer["summary"]["text"].startswith(
        "Partial: this answer covers 1 of the 102 SCuBA checks in the shipped catalogue; the other 101 are not in "
        "this answer.\n")


def test_local_answer_tool_description_names_both_platforms() -> None:
    [entry] = [tool for tool in TOOL_REGISTRY if tool.name == "auditex_local_answer"]
    assert entry.description.startswith("Read a completed Microsoft 365 or Google Workspace run's local answer")


def test_gws_severity_uses_the_customer_terms_and_orders_shall_first() -> None:
    should = _gws_rows(("GWS.GMAIL.2.1v1", DMARC_MET), severity="SHOULD")["policies"]
    odd = _gws_rows(("GWS.GMAIL.3.1v1", DMARC_MET), severity="shall")["policies"]
    payload = _gws_rows((DMARC_POLICY, DMARC_MET))
    payload["policies"] = should + odd + payload["policies"]
    digest = digest_from_assessment(payload)
    assert [(item["policy_id"], item["severity"]) for item in digest["items"]] == [
        (DMARC_POLICY, "Shall"), ("GWS.GMAIL.2.1v1", "Should"), ("GWS.GMAIL.3.1v1", "shall")]
    sources = [{value["name"]: value["source"] for value in item["values"]}["severity"] for item in digest["items"]]
    assert sources == ["catalogue", "catalogue", "tenant"]


def test_m365_severity_is_not_renamed() -> None:
    payload = _gws_rows(("MS.AAD.1.1v1", M365_MET))
    del payload["baseline"]
    [item] = digest_from_assessment(payload)["items"]
    assert item["severity"] == "SHALL"
    assert {value["name"]: value["source"] for value in item["values"]}["severity"] == "tenant"


def test_m365_digest_never_reads_the_google_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import auditex.answer_digest as ad
    from auditex.answer_digest import item_bank

    def refuse(*_args):
        raise AssertionError("an M365 digest read a Google file")

    monkeypatch.setattr(ad, "_gws_catalogue", refuse)
    monkeypatch.setattr(ad, "_gws_requirements", refuse)
    monkeypatch.setattr(ad, "_gws_catalogue_sentences", refuse)
    (tmp_path / "run-manifest.json").write_text('{"run_id":"synthetic"}')
    assess_run(tmp_path, policies=["MS.POWERBI.1.1v1"])
    [item] = build_digest(tmp_path)["items"]
    assert "requirement" in item_bank(item)


def test_a_google_reason_on_an_m365_payload_is_tenant_text() -> None:
    payload = _gws_rows((DMARC_POLICY, DMARC_MET))
    del payload["baseline"]
    [item] = digest_from_assessment(payload)["items"]
    sources = {value["name"]: value["source"] for value in item["values"]}
    assert sources["reason"] == "tenant" and sources["check"] == "tenant"
    assert "requirement" not in sources


# --- Repair round 2 (review M13-L16 round 2): a title-word person name, and coverage of the rows shown ------------

@pytest.mark.parametrize("name", ["Google Workspace", "Cisa Scuba"])
def test_a_person_named_like_the_title_cannot_change_the_google_heading(tmp_path: Path, name: str) -> None:
    run = _run_with_user_named(tmp_path, name)
    for profile in ("shareable", "customer_pack"):
        md = preview_report(run_dir=str(run), format_name="md", profile=profile)["content"]
        html = preview_report(run_dir=str(run), format_name="html", profile=profile)["content"]
        assert md.count(f"## {GWS_TITLE}\n\n{PARTIAL_REPORT}\n") == 1
        assert html.count(f"<section><h2>{GWS_TITLE}</h2>") == 1
    write_enterprise_handoff_pack(run, tmp_path / "pack")
    report = (tmp_path / "pack" / "report.md").read_text()
    assert report.count(f"## {GWS_TITLE}\n\n{PARTIAL_REPORT}\n") == 1
    assert name not in report.replace(GWS_TITLE, "").replace(PARTIAL_REPORT, "")


@pytest.mark.parametrize("fmt", ["md", "html", "json"])
def test_a_google_policy_without_an_explanation_is_named_with_its_verdict(google_run: Path, tmp_path: Path,
                                                                          fmt: str) -> None:
    import shutil
    run = tmp_path / "run"
    shutil.copytree(google_run, run)
    path = run / "model_assessment.json"
    payload = json.loads(path.read_text())
    [row] = [r for r in payload["policies"] if r["policy_id"] == DMARC_POLICY]
    requirement, = [claim for claim in row["claims"] if claim["id"] == "requirement_met"]
    assert requirement["status"] == "confirmed" and requirement["value"] is False
    assert row["rule_precheck"]["reason_text"] == DMARC_NOT_MET
    del row["explainer"]
    validate_assessment(payload)
    path.write_text(json.dumps(payload))
    content = preview_report(run_dir=str(run), format_name=fmt, profile="customer_pack",
                             include_sections=["policy_explanations"])["content"]
    if fmt == "json":
        parsed = json.loads(content)
        assert parsed["policies_without_explanation"] == [
            {"policy_id": DMARC_POLICY, "verdict": "not_met", "reason": DMARC_NOT_MET},
        ]
        explained = parsed["sections"]["policy_explanations"]
        assert Counter(row["policy_id"] for row in explained) == Counter(
            row["policy_id"] for row in payload["policies"] if row["policy_id"] != DMARC_POLICY
        )
        return
    text = content.replace("\\", "")
    assert "1 of the 138 assessed policies have no explanation in this report." in text and "Partial:" not in text
    expected = f"{DMARC_POLICY} - Not met: {DMARC_NOT_MET}"
    if fmt == "md":
        assert f"- {expected}" in text.splitlines()
    else:
        assert f"<li>{expected}</li>" in text
    assert text.count(f"{DMARC_POLICY} - ") == 1
    assert text.count("GWS.GMAIL.4.2v1") == 1


@pytest.mark.parametrize("depth", [101, 1000])
def test_a_calendar_named_as_deeply_nested_json_does_not_refuse_the_outputs(tmp_path: Path, depth: int) -> None:
    """GWS round 2 C1: tenant free text shaped as JSON nested past the depth limit is text; every export and the pack build."""
    from auditex.cli import run_exporter

    name = "[" * depth + "]" * depth
    sample = json.loads((REPO / "examples/google_workspace_sample.json").read_text())
    sample["google_calendar_posture"]["calendars"]["value"][0]["summary"] = name
    (tmp_path / "sample.json").write_text(json.dumps(sample))
    runs = tmp_path / "runs"
    assert run_google_offline(sample_path=tmp_path / "sample.json", out=runs, tenant_name="ci", run_name="google",
                              domain="example.com", customer_id=None,
                              as_of=datetime(2026, 11, 11, tzinfo=UTC)) == 0
    [run] = [path for path in runs.iterdir() if path.is_dir()]
    for exporter in ("csv", "html", "json", "md", "oscal", "sarif"):
        result = run_exporter(name=exporter, run_dir=str(run), output_path=str(tmp_path / f"out.{exporter}"))
        assert result, exporter
        assert (tmp_path / f"out.{exporter}").is_file(), exporter
    write_enterprise_handoff_pack(run, tmp_path / "pack")
    assert (tmp_path / "pack" / "report.md").is_file()
