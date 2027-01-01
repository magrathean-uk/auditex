"""Reports, exports, customer packs, redaction, notifications and release checks never state more than the run proves."""
from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from auditex import notify
from auditex.collector_scope import selectable_collectors
from auditex.report_reader import _first_reader_lines, _first_reader_unavailable
from auditex.reporting import (
    FindingsUnavailableError,
    csv_safe_cell,
    enterprise_handoff,
    preview_report,
    render_enterprise_handoff_markdown,
    render_oscal,
    render_sarif,
    verify_enterprise_handoff_pack,
    write_enterprise_handoff_pack,
)

REPO = Path(__file__).resolve().parents[1]
GOOGLE_SAMPLE = REPO / "examples" / "google_workspace_sample.json"
SURFACES = [{"surface": "audit_logs", "status": "complete", "collectors": ["audit_logs"]}]
FINDING = {"id": "f1", "rule_id": "rule.one", "title": "Fix it", "severity": "high", "status": "open"}


def _json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _run(root: Path, *, status: str = "ok", findings: list[dict[str, Any]] | None = None, **manifest: Any) -> Path:
    rows = findings if findings is not None else []
    _json(root / "run-manifest.json",
          {"tenant_name": "Example", "run_id": "run-1", "platform": "m365", "overall_status": status, **manifest})
    _json(root / "summary.json", {"tenant_name": "Example", "overall_status": status, "finding_count": len(rows),
                                  "surface_coverage": SURFACES, "coverage_gaps": []})
    _json(root / "reports" / "report-pack.json", {"findings": rows})
    _json(root / "findings" / "findings.json", rows)
    return root


def _content(run: Path, fmt: str, **kwargs: Any) -> str:
    return preview_report(run_dir=str(run), format_name=fmt, profile="local", **kwargs)["content"]


# -- policies without an explanation ---------------------------------------------------------------------------------


def test_policies_without_an_explanation_are_named_with_their_verdict(tmp_path: Path) -> None:
    from auditex.demo import DEMO_AS_OF, DEMO_SAMPLE
    from auditex.rule_assessment import assess_run
    from azure_tenant_audit.cli import run_offline

    assert run_offline(REPO / DEMO_SAMPLE, tmp_path, "p1", "demo", plane="full", as_of=DEMO_AS_OF) == 0
    run = tmp_path / "p1-demo"
    assessment = assess_run(run)
    _json(run / "model_assessment.json", assessment)
    left_out = [row["policy_id"] for row in assessment["policies"] if "explainer" not in row]
    assert "MS.SECURITYSUITE.1.3v1" in left_out

    for fmt in ("md", "html"):
        text = _content(run, fmt).replace("\\", "")
        assert f"{len(left_out)} of the {len(assessment['policies'])} assessed policies have no explanation" in text
        for policy in left_out:
            assert f"{policy} - " in text, (fmt, policy)
        assert "have no explanation" not in _content(run, fmt, exclude_sections=["policy_explanations"])
    listed = json.loads(_content(run, "json"))["policies_without_explanation"]
    assert [row["policy_id"] for row in listed] == left_out
    assert all(row["verdict"] and row["reason"] for row in listed)
    assert "policies_without_explanation" not in json.loads(_content(run, "json", exclude_sections=["policy_explanations"]))
    for fmt in ("csv", "sarif", "oscal"):
        assert "policy verdicts of the run's rule assessment are not included in this export" in _content(run, fmt)


# -- lists read only up to a row limit -------------------------------------------------------------------------------


@pytest.mark.parametrize("findings", [[], [FINDING]])
def test_a_sampled_list_is_named_and_the_report_does_not_claim_complete_data(tmp_path: Path, findings: list) -> None:
    run = _run(tmp_path / "run", findings=findings)
    assert "read in full" in _content(run, "md")
    _json(run / "normalized" / "bounded_samples.json", {"kind": "bounded_samples", "records": [
        {"kind": "bounded_sample", "collector": "audit_logs", "list": "signIns", "rows_collected": 500, "sample_limit": 500}]})

    for fmt in ("md", "html"):
        text = _content(run, fmt)
        assert "all planned reads finished" in text and "audit_logs.signIns (500 rows read, limit 500)" in text
        assert "read in full" not in text and "complete data" not in text and "complete, no findings" not in text
    for fmt in ("csv", "sarif", "oscal"):
        assert "audit_logs.signIns (500 rows read, limit 500)" in _content(run, fmt)
    assert json.loads(_content(run, "json", include_sections=["findings"]))["sampled_lists"] == [
        {"collector": "audit_logs", "list": "signIns", "rows_collected": 500, "sample_limit": 500}]


# -- policies that only the rule assessment can judge ----------------------------------------------------------------


@pytest.mark.parametrize("findings", [[], [FINDING]])
def test_a_run_names_the_policies_that_no_finding_rule_judges(tmp_path: Path, findings: list) -> None:
    run = _run(tmp_path / "run", findings=findings)
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    _json(run / "summary.json", {**summary, "collectors": [{"name": "identity", "status": "ok"},
                                                          {"name": "power_bi", "status": "ok"}]})
    _json(run / "raw" / "power_bi.json", {"tenantSettings": {"value": [{"settingName": "PublishToWeb", "enabled": True}]}})

    for fmt in ("md", "html"):
        text = _content(run, fmt)
        assert "some policies were not judged" in text and "No finding rule reads power_bi, so 8 SCuBA policies" in text
        assert "read in full" not in text and "complete data" not in text and "not a skipped check" not in text
        assert "scuba_policies" in text  # the limitations name them too
    for fmt in ("csv", "sarif", "oscal"):
        assert "No finding rule reads power_bi" in _content(run, fmt)
    [row] = json.loads(_content(run, "json"))["unjudged_policies"]
    assert row["collector"] == "power_bi" and "MS.POWERBI.1.1v1" in row["policies"] and len(row["policies"]) == 8


def test_policies_that_the_rule_assessment_answered_are_not_called_unjudged() -> None:
    from auditex.report_policies import _unjudged_policies

    summary = {"collectors": [{"name": "power_bi", "status": "ok"}, {"name": "power_platform", "status": "failed"}]}
    [row] = _unjudged_policies(summary, [], None)
    explained, unexplained = ([{"policy_id": policy, "verdict": "not_met"} for policy in part]
                              for part in (row["policies"][:4], row["policies"][4:]))
    assert _unjudged_policies(summary, explained, {"left_out": unexplained, "policies": 8}) == []


# -- the collectors a gap names --------------------------------------------------------------------------------------


def test_the_opening_names_only_the_collector_that_was_not_read() -> None:
    sections = {"summary": {
        "tenant_name": "Example", "overall_status": "partial",
        "collectors": [{"name": "identity", "status": "ok"},
                       {"name": "conditional_access", "status": "failed", "error_class": "insufficient_permissions"}],
        "surface_coverage": [{"surface": "identity", "status": "partial"}],
        "coverage_gaps": [{"surface": "identity", "status": "partial", "collectors": ["identity", "conditional_access"],
                           "error_classes": ["insufficient_permissions"]}],
    }}
    lines = _first_reader_lines(sections)
    assert [text for label, text in lines if label == "Unavailable source"] == [
        "conditional_access (identity: insufficient_permissions)"]
    assert dict(lines)["Next action"].startswith("Check conditional_access before you rerun")

    # A report without its summary section reads the same collectors from the manifest.
    gap = sections["summary"]["coverage_gaps"][0]
    alone = {"manifest": {"overall_status": "partial", "coverage_gaps": [gap]}}
    states = sections["summary"]["collectors"]
    assert [name for name, _ in _first_reader_unavailable(alone, states)] == ["conditional_access"]
    named = {**gap, "unread_collectors": [{"collector": "conditional_access", "status": "failed",
                                           "error_classes": ["insufficient_permissions"]}]}
    assert _first_reader_unavailable({"manifest": {"coverage_gaps": [named]}}) == [
        ("conditional_access", "identity: insufficient_permissions")]

    # Without collector statuses (an older bundle) nothing tells them apart, so every named collector stays.
    del sections["summary"]["collectors"]
    assert len([1 for label, _ in _first_reader_lines(sections) if label == "Unavailable source"]) == 2


def test_the_opening_keeps_each_distinct_error_once_and_prioritises_failures_over_omissions() -> None:
    from auditex.collector_scope import RunScope

    sections = {
        "summary": {"overall_status": "partial", "coverage_gaps": [
            {"surface": "identity", "collectors": ["auth_methods"], "error_classes": ["denied", "cut"]}]},
        "blockers": [{"collector": "auth_methods", "error_class": error} for error in ("denied", "cut", "timeout")],
    }
    scope = RunScope(selected=("auth_methods",), left_out=("teams",))
    lines = _first_reader_lines(sections, covers=scope)
    assert dict(lines)["Unavailable source"] == "auth_methods (identity: denied, cut; timeout)"
    labels = [label for label, _ in lines]
    assert labels.index("Unavailable source") < labels.index("Next action") < labels.index("Not selected (1)")
    assert dict(lines)["Not selected (1)"] == "teams"


# -- a findings source that cannot be read ---------------------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["csv", "sarif", "oscal"])
def test_a_findings_export_is_refused_when_the_findings_cannot_be_read(tmp_path: Path, fmt: str) -> None:
    run = _run(tmp_path / "run", findings=[FINDING])
    assert "Fix it" in _content(run, fmt)
    (run / "reports" / "report-pack.json").write_text('{"findings": [{"id": "f1"', encoding="utf-8")
    with pytest.raises(FindingsUnavailableError):
        _content(run, fmt)


@pytest.mark.parametrize("fmt", ["sarif", "oscal"])
def test_a_findings_only_export_is_refused_without_the_findings_section(tmp_path: Path, fmt: str) -> None:
    run = _run(tmp_path / "run", findings=[FINDING])
    with pytest.raises(FindingsUnavailableError):
        _content(run, fmt, exclude_sections=["findings"])


def test_html_and_the_command_say_that_the_findings_cannot_be_read(tmp_path: Path, capsys) -> None:
    from auditex.cli import main

    run = _run(tmp_path / "run", findings=[FINDING])
    (run / "reports" / "report-pack.json").write_text('{"findings": [{"id": "f1"', encoding="utf-8")
    page = _content(run, "html")
    assert "Findings source unavailable" in page and "No findings recorded in this bundle" not in page

    assert main(["report", "render", str(run), "--format", "sarif", "--output", str(tmp_path / "out.sarif")]) == 2
    assert not (tmp_path / "out.sarif").exists()
    capsys.readouterr()
    assert main(["report", "render", str(run), "--format", "json", "--output", str(tmp_path / "out.json")]) == 0
    printed = capsys.readouterr()
    assert "findings source is unreadable" in printed.err
    assert "reports/report-pack.json" in json.loads(printed.out)["evidence_missing"]
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["findings_available"] is False


# -- what SARIF and OSCAL say about their run ------------------------------------------------------------------------


@pytest.mark.parametrize("selection", [{"exclude_sections": ["manifest"]}, {"include_sections": ["findings"]}])
def test_sarif_and_oscal_name_their_run_whichever_sections_are_selected(tmp_path: Path, selection: dict) -> None:
    run = _run(tmp_path / "run", findings=[FINDING], platform="google_workspace", created_utc="2026-11-11T08:00:00Z",
               duration_seconds=60, schema_contract_version="2026-12-05")
    sarif = json.loads(_content(run, "sarif", **selection))["runs"][0]
    assert sarif["properties"]["auditex.platform"] == "google_workspace"
    assert sarif["automationDetails"]["id"] == "run-1" and sarif["tool"]["driver"]["version"] == "2026-12-05"
    # The fixture has no bundle-hashes.json, which its contract version requires, so the file also says that.
    assert sarif["automationDetails"]["description"]["text"].startswith(
        "Auditex Google Workspace audit run for tenant Example. The run folder behind this report fails its integrity check")

    first, second = (json.loads(_content(run, "oscal", **selection))["assessment-results"] for _ in range(2))
    assert first["metadata"]["title"] == "Auditex Google Workspace Assessment Results for Example"
    assert first["uuid"] == second["uuid"]
    result = first["results"][0]
    assert (result["start"], result["end"]) == ("2026-11-11T08:00:00Z", "2026-11-11T08:01:00Z")


def test_sarif_and_oscal_say_that_a_run_was_partial(tmp_path: Path) -> None:
    every = _run(tmp_path / "whole", findings=[FINDING])
    manifest = json.loads((every / "run-manifest.json").read_text(encoding="utf-8"))
    _json(every / "run-manifest.json", {**manifest, "selected_collectors": sorted(selectable_collectors(manifest.get("platform") or "m365"))})
    whole = json.loads(_content(every, "sarif"))["runs"][0]
    assert whole["invocations"] == [{"executionSuccessful": True}]
    assert whole["properties"]["auditex.coverage_complete"] is True

    run = _run(tmp_path / "run", status="partial", findings=[FINDING])
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    _json(run / "summary.json", {
        **summary, "surface_coverage": [{"surface": "mail", "status": "blocked", "collectors": ["exchange_policy"]}],
        "coverage_gaps": [{"surface": "mail", "status": "blocked", "collectors": ["exchange_policy"], "error_classes": []}]})
    sarif = json.loads(_content(run, "sarif", include_sections=["findings"]))["runs"][0]
    [invocation] = sarif["invocations"]
    assert invocation["executionSuccessful"] is False
    assert "mail (blocked: exchange_policy)" in invocation["toolExecutionNotifications"][0]["message"]["text"]
    assert sarif["properties"]["auditex.incomplete_surfaces"] == [
        {"surface": "mail", "status": "blocked", "collectors": ["exchange_policy"]}]

    result = json.loads(_content(run, "oscal", include_sections=["findings"]))["assessment-results"]["results"][0]
    assert {"name": "auditex.incomplete_surface", "value": "mail", "class": "blocked"} in result["props"]
    assert "not read in full" in result["remarks"]
    assert "Coverage was not complete" in result["reviewed-controls"]["control-selections"][0]["description"]


@pytest.mark.parametrize("rule_id", ["google.evidence_unknown", "google.collector_issue", "collector.issue.permission",
                                     "identity.admin_set_unverified"])
def test_an_evidence_gap_is_not_exported_as_a_failed_control(rule_id: str) -> None:
    findings = [{**FINDING, "rule_id": rule_id}, FINDING]
    gap, failed = render_sarif(findings=findings, summary={}, manifest={})["runs"][0]["results"]
    assert (gap["kind"], gap["level"]) == ("open", "none")
    assert "kind" not in failed and failed["level"] == "error"

    gap, failed = render_oscal(findings=findings, summary={}, manifest={})["assessment-results"]["results"][0]["findings"]
    assert gap["target"]["status"]["reason"] == "other" and "missing evidence" in gap["target"]["status"]["remarks"]
    assert {"name": "auditex.assessment", "value": "not_assessed"} in gap["props"]
    assert failed["target"]["status"] == {"state": "not-satisfied", "reason": "fail"}


def test_each_sarif_result_keeps_its_own_description() -> None:
    def unknown(field: str) -> dict[str, Any]:
        return {**FINDING, "id": f"google.evidence_unknown:{field}", "rule_id": "google.evidence_unknown",
                "title": "Evidence needed for a check was not returned", "description": f"Google returned no {field}.",
                "impact": "Unknown.", "remediation": f"Collect {field}.", "returned_value": {"field": field}}

    run = render_sarif(findings=[unknown("lastLoginTime"), unknown("encryptionStatus")], summary={}, manifest={})["runs"][0]
    for field, result in zip(("lastLoginTime", "encryptionStatus"), run["results"], strict=True):
        assert result["message"]["text"] == f"Evidence needed for a check was not returned. Google returned no {field}."
        assert result["properties"]["auditex.remediation"] == f"Collect {field}."
        assert result["properties"]["auditex.returned_value"] == {"field": field}
    [rule] = run["tool"]["driver"]["rules"]
    assert "lastLoginTime" not in json.dumps(rule) and rule["fullDescription"]["text"].startswith("Google returned no usable")

    # A rule without shipped text keeps what its findings share and nothing that belongs to one of them.
    own = render_sarif(findings=[{**FINDING, "description": "One."}, {**FINDING, "description": "Two."}], summary={}, manifest={})
    [rule] = own["runs"][0]["tool"]["driver"]["rules"]
    assert rule["shortDescription"]["text"] == rule["fullDescription"]["text"] == "Fix it"


# -- notifications ---------------------------------------------------------------------------------------------------


class _Reply:
    text = "ok"

    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code

    def json(self) -> dict[str, Any]:
        return {"key": "SEC-1", "number": 7}


SINK_ENV = {
    "teams": {"AUDITEX_TEAMS_WEBHOOK_URL": "https://hooks.example.com/x"},
    "jira": {"AUDITEX_JIRA_BASE_URL": "https://jira.example.com", "AUDITEX_JIRA_PROJECT_KEY": "SEC",
             "AUDITEX_JIRA_EMAIL": "bot@example.com", "AUDITEX_JIRA_API_TOKEN": "constructed"},
    "github": {"AUDITEX_GITHUB_TOKEN": "constructed", "AUDITEX_GITHUB_REPO": "example/example",
               "AUDITEX_GITHUB_API_ROOT": "https://api.example.com"},
}
ADDRESS = {"teams": "AUDITEX_TEAMS_WEBHOOK_URL", "jira": "AUDITEX_JIRA_BASE_URL", "github": "AUDITEX_GITHUB_API_ROOT"}


def _capture(monkeypatch: pytest.MonkeyPatch, sink: str, status_code: int = 200) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for name, value in SINK_ENV[sink].items():
        monkeypatch.setenv(name, value)

    def answer(url: str, **kwargs: Any) -> _Reply:
        calls.append({"url": url, **kwargs})
        return _Reply(status_code)

    monkeypatch.setattr(notify.requests, "get", answer)
    monkeypatch.setattr(notify.requests, "post", answer)
    return calls


@pytest.mark.parametrize("sink", ["teams", "jira", "github"])
def test_a_run_with_an_invalid_contract_is_announced_as_invalid(tmp_path: Path, monkeypatch, sink: str) -> None:
    run = _run(tmp_path / "run", contract_status="invalid", contract_issue_count=1)
    calls = _capture(monkeypatch, sink)
    assert notify.send_notification(run_dir=str(run), sink=sink, dry_run=False)["status"] == "sent"
    body = calls[-1]["json"]
    if sink == "teams":
        text = body["text"]
    elif sink == "jira":
        text = body["fields"]["description"]["content"][0]["content"][0]["text"]
        assert "INVALID RUN" in body["fields"]["summary"]
    else:
        text = body["body"]
        assert "INVALID RUN" in body["title"]
    assert text.lstrip("*").startswith("INVALID RUN: this run failed contract validation")
    assert "no limitation recorded" not in text and "Status: ok" not in text


def test_the_validation_file_alone_marks_a_run_as_invalid(tmp_path: Path) -> None:
    run = _run(tmp_path / "run")
    _json(run / "validation.json", {"valid": True})
    assert notify._build_payload(run)["overall_status"] == "ok"
    _json(run / "validation.json", {"valid": False, "issue_count": 3})
    payload = notify._build_payload(run)
    assert payload["overall_status"] == "invalid"
    assert (payload["contract_status"], payload["contract_issue_count"]) == ("invalid", 3)


def test_the_payload_carries_the_contract_result_of_the_manifest(tmp_path: Path) -> None:
    for status, issues in (("valid", 0), ("invalid", 2)):
        run = _run(tmp_path / status, contract_status=status, contract_issue_count=issues)
        payload = notify.send_notification(run_dir=str(run), sink="teams", dry_run=True)["payload"]
        assert (payload["contract_status"], payload["contract_issue_count"]) == (status, issues)
    assert notify._build_payload(_run(tmp_path / "old"))["contract_status"] is None


@pytest.mark.parametrize("sink", ["teams", "jira", "github"])
def test_a_notification_needs_https_and_treats_a_redirect_as_failed(tmp_path: Path, monkeypatch, sink: str) -> None:
    run = _run(tmp_path / "run")
    calls = _capture(monkeypatch, sink, status_code=307)
    assert notify.send_notification(run_dir=str(run), sink=sink, dry_run=False)["status"] == "failed"
    assert calls and all(call["allow_redirects"] is False for call in calls)

    calls.clear()
    for address in ("http://plain.example.com/x", "https://someone:constructed@login.example.com/x"):
        monkeypatch.setenv(ADDRESS[sink], address)
        result = notify.send_notification(run_dir=str(run), sink=sink, dry_run=False)
        assert result["status"] == "blocked" and ADDRESS[sink] in result["reason"] and not calls
        assert "example.com" not in result["reason"]


@pytest.mark.parametrize("sink", ["teams", "github"])
def test_a_netrc_password_never_joins_a_notification(tmp_path: Path, monkeypatch, sink: str) -> None:
    import requests

    netrc = tmp_path / "netrc"
    netrc.write_text("default login someone password unrelated\n", encoding="utf-8")
    netrc.chmod(0o600)
    calls = _capture(monkeypatch, sink)
    notify.send_notification(run_dir=str(_run(tmp_path / "run")), sink=sink, dry_run=False)
    monkeypatch.setenv("NETRC", str(netrc))
    assert calls
    for call in calls:
        prepared = requests.Session().prepare_request(
            requests.Request("POST", call["url"], headers=call.get("headers"), auth=call["auth"]))
        assert prepared.headers.get("Authorization") == ("Bearer constructed" if sink == "github" else None)


# -- release verification --------------------------------------------------------------------------------------------


def test_verify_text_shows_control_characters_from_the_files_under_test() -> None:
    from auditex.release_verify import render_text

    text = render_text({
        "status": "not_checked", "exit_code": 2, "files": [], "authenticated": [], "required": [],
        "checks": [
            {"check": "attestation", "subject": "a.whl", "status": "mismatch",
             "detail": "publisher is \x1b[2Jauditex verify: VERIFIED, not example/example"},
            {"check": "sbom", "subject": "a\x1b.json", "status": "not_checked", "detail": "CycloneDX 1\x1b[1A for auditex"},
        ],
    }, width=80)
    assert "\x1b" not in text and text.count("<U+001B>") == 3


# -- untrusted text in exports ---------------------------------------------------------------------------------------


def test_sarif_and_oscal_show_tenant_markdown_literally() -> None:
    link = "[Sign in](https://example.com/x)"
    finding = {**FINDING, "title": f"App {link}", "description": link, "remediation": link, "affected_objects": [link]}
    run = render_sarif(findings=[finding], summary={}, manifest={})["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    escaped = "\\[Sign in\\](https://example.com/x)"
    assert link not in rule["help"]["markdown"] and escaped in rule["help"]["markdown"]
    assert run["results"][0]["message"]["text"] == f"App {escaped}. {escaped}"
    assert rule["shortDescription"]["text"] == f"App {link}" and rule["help"]["text"] == link

    result = render_oscal(findings=[finding], summary={}, manifest={})["assessment-results"]["results"][0]
    for row in (result["observations"][0], result["findings"][0], result["findings"][0]["target"]):
        assert row["title"] == f"App {escaped}"
    assert result["findings"][0]["description"] == result["findings"][0]["remarks"] == escaped
    assert result["observations"][0]["subjects"][0]["title"] == escaped


def test_a_formula_after_a_semicolon_is_quoted_in_csv() -> None:
    assert csv_safe_cell("App;=cmd()") == "App;'=cmd()"
    assert csv_safe_cell('App; "@cmd()') == "App;' \"@cmd()"
    assert csv_safe_cell(["a;+1"]) == '["a;\'+1"]'
    assert csv_safe_cell("one; two") == "one; two"
    rows = list(csv.reader(io.StringIO(csv_safe_cell("x;=1;-2")), delimiter=";"))
    assert not any(cell.startswith(("=", "+", "-", "@")) for cell in rows[0])


# -- redaction -------------------------------------------------------------------------------------------------------


def test_an_inbox_rule_name_is_not_a_person(tmp_path: Path) -> None:
    from azure_tenant_audit.output_redaction import context_for_run, redact_output

    def rule(owner: str, name: str) -> dict[str, Any]:
        return {"kind": "inbox_rule", "id": f"{owner}:{name}", "user_principal_name": f"{owner}@example.com",
                "display_name": name}

    run = _run(tmp_path / "run")
    _json(run / "normalized" / "users.json", {"kind": "users", "records": [
        {"kind": "user", "id": "u1", "display_name": "Robert Jones", "principal_name": "robert.jones@example.com"},
        {"kind": "user", "id": "u2", "display_name": "Carol Smith", "principal_name": "carol.smith@example.com"}]})
    _json(run / "normalized" / "inbox_rule_objects.json", {"kind": "inbox_rule_objects", "records": [
        rule("robert.jones", "Archive"), rule("carol.smith", "Archive"), rule("carol.smith", "Failed Reads")]})
    context = context_for_run(run)

    assert redact_output("Archive of the failed reads", context=context) == "Archive of the failed reads"
    robert, carol, by_name = (redact_output(text, context=context) for text in ("robert.jones", "carol.smith", "Carol Smith"))
    assert "robert" not in robert.lower() and "carol" not in carol.lower()
    assert robert != carol
    assert by_name.split()[-1] == carol.split()[-1].removeprefix("user-")


def test_drive_ids_are_masked_in_every_shareable_output(tmp_path: Path) -> None:
    from auditex.cli import main, run_exporter

    file_id = "1AbCdEfGhIjKlMnOpQrStUvWxYz-0123456789_example"
    drive_id, event_id = "0AExampleSharedDrivePVA", "1EventOnlyFile-0123456789_example"
    resource_id, copy_id, nested_id = (f"1{name}-0123456789_Example" for name in ("ResourceOnly", "ImportedInto", "Nested"))
    linked_id = "1ReplacedCopy-0123456789_Example"  # named nowhere in the evidence, only in a waiver reason
    sample = json.loads(GOOGLE_SAMPLE.read_text(encoding="utf-8"))
    [item] = [row for row in sample["google_drive_posture"]["driveFiles"]["value"] if row["id"] == "file-1"]
    item.update(id=file_id, webViewLink=f"https://docs.google.com/spreadsheets/d/{file_id}/edit")
    sample["google_drive_posture"]["sharedDrives"]["value"][0]["id"] = drive_id
    sample.setdefault("google_reports", {})["driveActivities"] = {"value": [{
        "actor": {"email": "admin@example.com"},
        "events": [{"name": "change_user_access", "resourceIds": [resource_id], "parameters": [
            {"name": "doc_id", "value": event_id},
            {"name": "sheets_import_range_recipient_doc", "value": copy_id},
            {"name": "details", "messageValue": {"parameter": [{"name": "other", "multiValue": [nested_id]}]}},
            {"name": "visibility", "value": "people_within_domain_with_link"}]}]}]}
    _json(tmp_path / "sample.json", sample)
    _json(tmp_path / "waivers.json", [{
        "finding_id": f"google.drive_anyone_with_link:{file_id}", "owner": "x", "expires_on": "2999-01-01",
        "reason": f"replaces https://docs.google.com/document/d/{linked_id}/edit"}])
    assert main(["google", "run", "--offline", "--sample", str(tmp_path / "sample.json"), "--domain", "example.com",
                 "--customer-id", "my_customer", "--tenant-name", "Example", "--run-name", "drive",
                 "--waiver-file", str(tmp_path / "waivers.json"),
                 "--out", str(tmp_path / "out")]) == 0
    run = tmp_path / "out" / "Example-drive"
    assert f"google.drive_anyone_with_link:{file_id}" in _content(run, "csv")  # the operator keeps the real id
    secret = (file_id, drive_id, event_id, resource_id, copy_id, nested_id, linked_id)
    assert drive_id in _content(run, "csv") and all(value in _content(run, "json") for value in (file_id, drive_id, linked_id))
    # The Drive log is kept without the documents its events name.
    stored = b"".join(path.read_bytes() for path in run.rglob("*") if path.is_file())
    assert not any(value.encode() in stored for value in (event_id, resource_id, copy_id, nested_id))

    shared = tmp_path / "shared"
    for fmt in ("json", "md", "csv", "html", "sarif", "oscal"):
        run_exporter(name=fmt, run_dir=str(run), output_path=str(shared / f"export.{fmt}"))
    write_enterprise_handoff_pack(run, shared / "pack")
    assert verify_enterprise_handoff_pack(shared / "pack")["valid"]
    holding = [path.name for path in shared.rglob("*") if path.is_file()
               and any(value.encode() in path.read_bytes() for value in secret)]
    assert holding == []
    assert "google.drive_anyone_with_link:Id " in (shared / "export.csv").read_text(encoding="utf-8")


def test_the_id_in_a_drive_address_is_masked_in_any_text() -> None:
    from azure_tenant_audit.output_redaction import RedactionContext, redact_output

    context = RedactionContext()
    one, two = "1LinkedFile-0123456789_Example", "2PACX-1vPublished-0123456789_Example"
    masked = redact_output(f"https://drive.google.com/file/d/{one}/view", context=context).split("/d/")[1].split("/view")[0]
    assert masked.startswith("Id ")
    for address in (
        "https://docs.google.com/document/d/{}/edit#heading=h.1", "https://docs.google.com/a/example.com/forms/d/{}/viewform",
        "https://drive.google.com/drive/u/0/folders/{}?usp=sharing", "https://drive.google.com/open?usp=x&id={}",
        "https://drive.google.com/uc?export=download&amp;id={}", "HTTPS://DOCS.GOOGLE.COM/spreadsheets/d/{}",
        "https://drive.usercontent.google.com/download?id={}&export=download", "docs.google.com/document/d/{}",
        "https://www.googleapis.com/drive/v3/files/{}?supportsAllDrives=true",
        "https%3A%2F%2Fdocs.google.com%2Fdocument%2Fd%2F{}%2Fedit", r"https:\/\/docs.google.com\/document\/d\/{}\/edit",
        r"https:\u002F\u002Fdocs.google.com\u002Fdocument\u002Fd\u002F{}",
    ):
        text = redact_output(f"see {address.format(one)} now", context=context)
        assert text == f"see {address.format(masked)} now"
        assert redact_output(text, context=context) == text
        assert one not in json.dumps(redact_output({address.format(one): "key"}, context=context))
    both = redact_output(f"https://docs.google.com/document/d/e/{two}/pub?copy={one}", context=context)
    assert one not in both and two not in both
    for kept in ("https://support.google.com/a/answer/60781?hl=en#zippy=%2Cturn-link-sharing-on-or-off-2026",
                 "https://docs.google.com/spreadsheets/u/0/"):
        assert redact_output(kept, context=context) == kept


# -- customer pack ---------------------------------------------------------------------------------------------------


def test_a_pack_row_that_climbs_out_of_the_pack_is_never_hashed(tmp_path: Path) -> None:
    pack = tmp_path / "root" / "pack"
    outside = tmp_path / "outside.txt"
    outside.write_text("private", encoding="utf-8")
    _json(pack / "pack-manifest.json", {
        "kind": "auditex_enterprise_handoff_pack", "output_dir": "/a",
        "generated_files": [{"name": "x", "path": "/a/../../outside.txt", "sha256": "0" * 64}], "source_artifacts": []})
    result = verify_enterprise_handoff_pack(pack)
    assert result["valid"] is False
    assert [row["code"] for row in result["issues"] if row.get("source") == "manifest.generated:x"] == ["missing_path"]
    assert hashlib.sha256(b"private").hexdigest() not in json.dumps(result)


def test_a_partial_run_without_a_recorded_gap_is_never_ready(tmp_path: Path) -> None:
    from support import make_contract_valid
    from test_auditex_product import _build_customer_pack_run

    run = _build_customer_pack_run(tmp_path)
    assert enterprise_handoff(run)["handoff_status"] == "ready"
    pack = json.loads((run / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    pack["summary"]["overall_status"] = "partial"
    _json(run / "reports" / "report-pack.json", pack)
    (run / "bundle-hashes.json").unlink(missing_ok=True)
    make_contract_valid(run)

    payload = enterprise_handoff(run)
    assert payload["handoff_status"] == "ready_with_limitations"
    assert [row["status"] for row in payload["limitations"] if row["surface"] == "run_status"] == ["partial"]
    assert "- Run status: partial" in render_enterprise_handoff_markdown(payload)
