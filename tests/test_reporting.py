from __future__ import annotations

import csv
import io
import json
import re
from html import escape
from pathlib import Path

import pytest

from auditex.collector_scope import selectable_collectors
from auditex.exporters import list_exporters
from auditex.report_html import (
    _link_map,
    _register_table,
    _render_actions_table,
    _render_html,
)
from auditex.report_markdown import _render_markdown
from auditex.report_reader import _first_reader_evidence_line, _first_reader_lines
from auditex.report_text import _markdown_value
from auditex.reporting import preview_report, render_report
from azure_tenant_audit.output_redaction import ensure_pseudonym_key


def _write_run(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run-manifest.json").write_text(
        json.dumps(
            {
                "tenant_name": "acme",
                "run_id": "run-1",
                "overall_status": "partial",
                "live_readiness_path": "live-readiness.json",
                "api_inventory_path": "api-inventory.json",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "reports").mkdir(exist_ok=True)
    (run_dir / "findings").mkdir(exist_ok=True)
    (run_dir / "normalized").mkdir(exist_ok=True)
    (run_dir / "reports" / "report-pack.json").write_text(
        json.dumps(
            {
                "summary": {
                    "tenant_name": "acme",
                    "overall_status": "partial",
                    "finding_count": 2,
                    "blocker_count": 1,
                    "open_count": 1,
                    "accepted_count": 1,
                    "risk": {"grade": "high", "score": 40},
                },
                "executive_summary": {
                    "tenant_name": "acme",
                    "quality": "partial",
                    "top_findings": [{"id": "finding-1", "title": "Fix sharing", "severity": "high"}],
                },
                "technical_appendix": {
                    "evidence_path_count": 2,
                    "proof_table_count": 1,
                    "data_handling": "read_only_audit_default",
                },
                "reviewer_index": {
                    "start_here": [
                        {
                            "section": "executive_summary",
                            "artifact_path": "reports/report-pack.json",
                            "reason": "Start with posture and top findings.",
                        }
                    ],
                    "prove_this": [
                        {
                            "finding_id": "finding-1",
                            "severity": "high",
                            "proof_status": "supported",
                            "artifact_path": "normalized/users.json",
                            "record_key": "user:alice",
                        }
                    ],
                    "known_limits": [
                        {
                            "surface": "mail",
                            "status": "partial",
                            "message": "mail coverage is partial",
                        }
                    ],
                },
                "limitations": [
                    {
                        "surface": "mail",
                        "status": "partial",
                        "message": "mail coverage is partial",
                        "collectors": ["google_gmail_settings"],
                    }
                ],
                "findings": [
                    {
                        "id": "finding-1",
                        "rule_id": "google.gmail_external_forwarding",
                        "title": "Fix sharing",
                        "severity": "high",
                        "status": "open",
                        "impact": "Mail leaves the tenant boundary.",
                        "remediation": "Disable unapproved forwarding.",
                    },
                    {"id": "finding-2", "title": "Accepted", "severity": "medium", "status": "accepted_risk"},
                ],
                "action_plan": [{"id": "finding-1", "title": "Fix sharing", "severity": "high"}],
                "next_actions": [
                    {
                        "id": "finding-1",
                        "title": "Fix sharing",
                        "severity": "high",
                        "remediation": "Disable unapproved forwarding.",
                    }
                ],
                "license_profile": {"minimum_live_access": "delegated_read_login", "production_writes": False},
                "auditor_score": {"score": 82, "grade": "strong", "components": {"evidence_depth": 100}},
                "attack_paths": [
                    {
                        "id": "attack_path:primary",
                        "summary": "identity -> mail_exfiltration",
                        "severity": "high",
                        "stage_count": 2,
                    }
                ],
                "control_simulator": {"current_risk_score": 15, "simulated_best_score": 0, "actions": []},
                "report_qa": {"status": "pass", "unsupported_claims": [], "low_confidence_findings": []},
                "replay_context": {"requires_live_tenant": False, "input": "saved_bundle_or_synthetic_evidence"},
                "proof_table": [
                    {
                        "finding_id": "finding-1",
                        "id": "finding-1",
                        "rule_id": "google.gmail_external_forwarding",
                        "title": "Fix sharing",
                        "severity": "high",
                        "confidence": "high",
                        "proof_status": "supported",
                        "evidence_count": 1,
                        "collector": "google_gmail_settings",
                        "artifact_path": "normalized/users.json",
                        "artifact_kind": "normalized",
                        "record_key": "user:alice",
                        "json_pointer": "/records/0",
                    }
                ],
                "evidence_paths": ["findings/findings.json", "normalized/users.json"],
            }
        ),
        encoding="utf-8",
    )
    summary_payload = {"collectors": [], "assurance": {"grade": "usable", "score": 75}}
    summary_payload["surface_coverage"] = [
        {"surface": "identity", "status": "complete"},
        {"surface": "mail", "status": "partial"},
    ]
    summary_payload["provider_scorecard"] = {
        "platform": "google_workspace",
        "score": 80,
        "grade": "usable",
        "surface_count": 2,
        "coverage_gap_count": 1,
        "surfaces": [
            {"surface": "identity", "status": "complete", "score": 100},
            {"surface": "mail", "status": "partial", "score": 60, "gap_severity": "medium"},
        ],
    }
    summary_payload["coverage_gaps"] = [
        {
            "surface": "mail",
            "status": "partial",
            "severity": "medium",
            "collectors": ["google_gmail_settings"],
            "error_classes": ["invalid_scope"],
            "message": "mail coverage is partial; affected collectors: google_gmail_settings",
        }
    ]
    (run_dir / "summary.json").write_text(json.dumps(summary_payload), encoding="utf-8")
    (run_dir / "live-readiness.json").write_text(
        json.dumps(
            {
                "trust_level": "partial",
                "trusted_collectors": ["identity"],
                "cannot_trust": ["google_gmail_settings"],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "api-inventory.json").write_text(
        json.dumps(
            {
                "schema_version": "2026-04-21",
                "platform": "google_workspace",
                "declared_collectors": [{"collector": "google_directory", "observed_call_count": 1}],
                "observed_calls": [
                    {
                        "collector": "google_directory",
                        "method": "GET",
                        "endpoint": "admin.directory.users.list",
                        "status": "ok",
                        "item_count": 2,
                        "data_class": "directory_identity",
                    }
                ],
                "counts": {"observed_calls": 1},
                "safety": {"read_only": True, "no_content_reads": True},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "reports" / "action-plan.json").write_text(
        json.dumps([{"id": "finding-1", "title": "Fix sharing", "severity": "high"}]),
        encoding="utf-8",
    )
    (run_dir / "findings" / "findings.json").write_text(
        json.dumps(
            [
                {"id": "finding-1", "title": "Fix sharing", "severity": "high", "status": "open"},
                {"id": "finding-2", "title": "Accepted", "severity": "medium", "status": "accepted_risk"},
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "normalized" / "users.json").write_text(
        json.dumps({"kind": "users", "records": [{"key": "user:1", "display_name": "Alice"}]}),
        encoding="utf-8",
    )


def test_render_report_respects_section_filters(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    result = render_report(
        run_dir=str(run_dir),
        format_name="json",
        include_sections=["summary", "action_plan"],
        profile="local",
    )

    payload = json.loads(Path(result["output_path"]).read_text(encoding="utf-8"))
    assert payload["sections"]["summary"]["tenant_name"] == "acme"
    assert "action_plan" in payload["sections"]
    assert "findings" not in payload["sections"]


def test_render_report_supports_md_csv_and_html(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    md_result = render_report(run_dir=str(run_dir), format_name="md", profile="local")
    csv_result = render_report(run_dir=str(run_dir), format_name="csv", profile="local")
    html_result = render_report(run_dir=str(run_dir), format_name="html", profile="local")

    md_content = Path(md_result["output_path"]).read_text(encoding="utf-8")
    assert md_content.startswith("# Auditex Report")
    assert "Risk: high / 40 (higher is worse)" in md_content
    assert "Evidence coverage: usable / 75" in md_content
    assert "Scorecard: usable / 80" in md_content
    assert "Live readiness: partial" in md_content
    assert "Cannot trust: google_gmail_settings" in md_content
    assert "## Executive Summary" in md_content
    assert "## Reviewer Index" in md_content
    assert "### Review guide" in md_content
    assert "### Evidence to check" in md_content
    assert "### Known limits" in md_content
    assert "read_only_audit_default" in md_content
    assert "## Next Actions" in md_content
    assert "## Evidence quality score (not a security rating)" in md_content
    assert "does not mean that the tenant is secure" in md_content
    assert "identity -> mail_exfiltration" in md_content
    assert "## Report QA" in md_content
    assert "identity: complete" in md_content
    assert "mail: partial" in md_content
    assert "## Coverage Gaps" in md_content
    assert "mail coverage is partial; affected collectors: google_gmail_settings" in md_content
    assert "invalid_scope" in md_content
    assert "google.gmail_external_forwarding" in md_content
    assert "Mail leaves the tenant boundary." in md_content
    assert "Disable unapproved forwarding." in md_content
    assert "## Proof Table" in md_content
    assert "google_gmail_settings" in md_content
    assert "user:alice" in md_content
    assert "## API Calls" in md_content
    assert "admin.directory.users.list" in md_content
    assert "No content reads: True" in md_content
    csv_content = Path(csv_result["output_path"]).read_text(encoding="utf-8")
    assert "finding-1" in csv_content
    assert "google.gmail_external_forwarding" in csv_content
    assert "Disable unapproved forwarding." in csv_content
    html_content = Path(html_result["output_path"]).read_text(encoding="utf-8")
    assert "<html" in html_content.lower()
    assert "Evidence quality score (not a security rating)</h2><p>" in html_content
    assert "Mail leaves the tenant boundary." in html_content
    assert "Disable unapproved forwarding." in html_content
    assert "Proof Table" in html_content
    assert "user:alice" in html_content
    assert "Executive Summary" in html_content
    assert "Reviewer Index" in html_content
    assert "Report QA" in html_content
    assert "admin.directory.users.list" not in html_content  # the HTML names the file; report.md keeps the calls
    assert ('<h2>API Calls</h2><p class="bundle-ref">In the run bundle: <code class="id">api-inventory.json</code></p>'
            in html_content)


def test_preview_report_returns_content_without_writing(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    result = preview_report(run_dir=str(run_dir), format_name="json", include_sections=["summary"], profile="local")

    payload = json.loads(result["content"])
    assert result["format"] == "json"
    assert result["sections"] == ["summary"]
    assert result["citations"] == [
        {
            "artifact_path": "summary.json",
            "reason": "Top-level run summary for this preview.",
        }
    ]
    assert result["citation_summary"]["artifact_count"] == 1
    assert result["evidence_missing"] == []
    assert payload["sections"]["summary"]["tenant_name"] == "acme"
    assert payload["sections"]["summary"]["live_readiness"]["trust_level"] == "partial"


def test_list_exporters_includes_builtin_formats() -> None:
    rows = list_exporters()
    names = {row["name"] for row in rows}
    assert {"json", "md", "csv", "html"}.issubset(names)


def _set_manifest(run_dir: Path, **fields: object) -> None:
    path = run_dir / "run-manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest.update(fields)
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _write_clear_run(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run-manifest.json").write_text(
        json.dumps(
            {
                "tenant_name": "fabrikam",
                "run_id": "run-9",
                "platform": "m365",
                "mode": "live",
                "created_utc": "2026-11-28T08:00:00Z",
                "overall_status": "ok",
                "selected_collectors": sorted(selectable_collectors("m365")),  # an all-clear needs a run of all of them
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "tenant_name": "fabrikam",
                "overall_status": "ok",
                "finding_count": 0,
                "surface_coverage": [
                    {"surface": "identity", "status": "complete"},
                    {"surface": "mail", "status": "complete"},
                ],
                "coverage_gaps": [],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "findings").mkdir(exist_ok=True)
    (run_dir / "findings" / "findings.json").write_text("[]", encoding="utf-8")


_PARTIAL_FIRST_READER_MD = """## Run summary

- Tenant: acme
- Provider: Google Workspace
- Run: run-1
- Run created: 30 Nov 2026, 09:15:00 UTC
- Handling: local profile (unmasked)
- Result: incomplete. Checks with too little evidence were left unassessed.
- Unavailable source: google_gmail_settings (mail: invalid_scope)
- Next action: Check google_gmail_settings before you rerun the audit. See Coverage Gaps for details.
- Coverage: 1 of 2 surfaces complete. Incomplete: mail (partial)
- Run status: partial
"""

_CLEAR_FIRST_READER_MD = """## Run summary

- Tenant: fabrikam
- Provider: Microsoft 365
- Run: run-9 (live)
- Run created: 28 Nov 2026, 08:00:00 UTC
- Handling: local profile (unmasked)
- Result: complete, no findings. Every surface was read in full.
- Coverage: 2 of 2 surfaces complete
"""


def test_partial_report_opens_with_status_scope_date_source_and_next_action(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    _set_manifest(run_dir, created_utc="2026-11-30T09:15:00Z")

    md = Path(render_report(run_dir=str(run_dir), format_name="md", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert _PARTIAL_FIRST_READER_MD in md
    first_screen = "\n".join(md.splitlines()[:24])
    assert "## Run summary" in first_screen
    assert "Unavailable source: google_gmail_settings" in first_screen
    assert md.count("- Tenant: acme") == 1
    assert md.index("## Run summary") < md.index("## Priorities") < md.index("Disable unapproved forwarding.")
    assert "1. Fix sharing (high)" in md
    assert "Evidence for priority 1: normalized/users.json, record user:alice" in md


def test_clear_report_opens_with_status_scope_and_date(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)

    md = Path(render_report(run_dir=str(run_dir), format_name="md", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert _CLEAR_FIRST_READER_MD in md
    assert "Coverage evidence: summary.json (coverage per surface)" in md
    assert "Unavailable source" not in md
    assert "Next action:" not in md


def test_report_without_status_or_date_says_unknown(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    _set_manifest(run_dir, overall_status=None, created_utc=None)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    summary["overall_status"] = None
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    md = Path(render_report(run_dir=str(run_dir), format_name="md", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert "- Result: unknown. The run status is missing. Treat these results as incomplete." in md
    assert "complete, no findings" not in md
    assert "- Date: not recorded in this bundle\n" in md


def _write_section_gap_run(run_dir: Path, *, coverage_in_summary: bool = True, finding_count: int = 3) -> None:
    """A section-scoped gap: every collector ran (overall ok) but the mail surface is partial."""
    surface_coverage = [{"surface": "identity", "status": "complete"}, {"surface": "mail", "status": "partial"}]
    coverage_gaps = [{"surface": "mail", "status": "partial", "collectors": ["exchange"], "error_classes": ["section_cut"]}]
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run-manifest.json").write_text(
        json.dumps(
            {
                "tenant_name": "fabrikam",
                "run_id": "run-9",
                "platform": "m365",
                "mode": "live",
                "created_utc": "2026-11-28T08:00:00Z",
                "overall_status": "ok",
                "surface_coverage": surface_coverage,
                "coverage_gaps": coverage_gaps,
            }
        ),
        encoding="utf-8",
    )
    summary: dict[str, object] = {"tenant_name": "fabrikam", "overall_status": "ok", "finding_count": finding_count}
    if coverage_in_summary:
        summary.update(surface_coverage=surface_coverage, coverage_gaps=coverage_gaps)
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (run_dir / "findings").mkdir(exist_ok=True)
    (run_dir / "findings" / "findings.json").write_text(
        json.dumps([{"id": f"f{i}", "title": "Open risk", "severity": "high", "status": "open"} for i in range(finding_count)]),
        encoding="utf-8",
    )


_SECTION_GAP_FIRST_READER_MD = """## Run summary

- Tenant: fabrikam
- Provider: Microsoft 365
- Run: run-9 (live)
- Run created: 28 Nov 2026, 08:00:00 UTC
- Handling: local profile (unmasked)
- Result: incomplete. Checks with too little evidence were left unassessed.
- Unavailable source: exchange (mail: section_cut)
- Next action: Check exchange before you rerun the audit.
- Coverage: 1 of 2 surfaces complete. Incomplete: mail (partial)

Coverage evidence: run-manifest.json (coverage per surface)
"""


def test_report_without_summary_section_reads_coverage_from_the_manifest(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_section_gap_run(run_dir)

    md = Path(
        render_report(run_dir=str(run_dir), format_name="md", profile="local", exclude_sections=["summary"])["output_path"]
    ).read_text(encoding="utf-8")

    assert _SECTION_GAP_FIRST_READER_MD in md
    assert "Result: complete" not in md


def test_report_without_summary_or_findings_does_not_claim_no_findings(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_section_gap_run(run_dir)

    md = Path(
        render_report(
            run_dir=str(run_dir), format_name="md", profile="local", exclude_sections=["summary", "findings"]
        )["output_path"]
    ).read_text(encoding="utf-8")

    assert _SECTION_GAP_FIRST_READER_MD in md
    assert "complete, no findings" not in md
    assert "No findings from what was read" not in md


def test_ok_run_without_recorded_coverage_is_unknown_not_complete(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    del summary["surface_coverage"], summary["coverage_gaps"]
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

    md = Path(render_report(run_dir=str(run_dir), format_name="md", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert "- Result: unknown. The run did not record coverage by surface. Treat these results as incomplete." in md
    assert "No findings were recorded. The unchecked areas remain unknown." in md
    assert "- Coverage: not recorded in this bundle\n" in md
    assert "Result: complete" not in md


def test_html_next_action_names_a_section_the_html_report_has(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    html_text = Path(render_report(run_dir=str(run_dir), format_name="html", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert ("<strong>Next action:</strong> Check google_gmail_settings before you rerun the audit. "
            '<a href="#summary-gaps">See coverage gaps in Summary</a>') in html_text
    assert html_text.count('<tr id="summary-gaps"><th scope="row">coverage_gaps</th>') == 1
    assert "<h2>Summary</h2>" in html_text


def test_next_action_links_only_to_the_included_record_of_what_failed() -> None:
    sections = {"manifest": {"coverage_gaps": [{"surface": "identity", "collectors": ["identity", "auth_methods"],
                                                "error_classes": ["denied"]}]}}
    page = _render_html(sections)
    assert "Check identity and auth_methods before you rerun the audit." in page
    assert "identity (denied)" in page and "identity (identity:" not in page
    assert '<a href="#manifest-gaps">See coverage gaps in Manifest</a>' in page
    assert page.count('id="manifest-gaps"') == 1
    assert "#summary-gaps" not in page
    page = _render_html({"summary": {}, "blockers": [{"collector": "identity", "error_class": "denied"}]})
    assert '<a href="#blockers">See blockers</a>' in page
    assert '<section id="blockers"><h2>Blockers</h2>' in page


def test_wide_blockers_keep_the_message_and_nested_recommendations_in_labelled_rows() -> None:
    blocker = {"collector": "identity", "item": "users", "status": "partial", "endpoint": None,
               "error_class": "collection_limit", "error": "Cut short after 7 users.",
               "recommendations": {"auditor_profile": "auto", "notes": None}}
    page = _render_html({"blockers": [blocker, {"collector": "mail", "error": "Forbidden"}]})
    section = page.split('<section id="blockers">')[1].split("</section>")[0]
    assert section.count('class="register register-facts"') == 3
    assert '<th scope="row">error</th><td>Cut short after 7 users.</td>' in section
    assert '<th scope="row">auditor_profile</th><td>auto</td>' in section
    assert '<th scope="row">error</th><td>Forbidden</td>' in section
    assert section.index("Cut short") < section.index("Forbidden")


def test_collector_count_stays_visible_with_the_full_selection_available_without_script() -> None:
    from auditex.collector_scope import RunScope

    scope = RunScope(selected=("identity",), left_out=("teams", "power_bi"), opt_in=("power_bi",))
    page = _render_html({"summary": {"overall_status": "partial"}}, scope=scope)
    assert ('<details class="selection"><summary>Not selected (2 of 3 collectors)</summary>'
            '<p>teams (opt-in: power_bi)</p></details>') in page
    # A browser that cannot expand closed details in print still has the full list outside the disclosure.
    assert ('</details><p class="selection-print"><strong>Not selected (2 of 3 collectors)</strong>'
            '<br>teams (opt-in: power_bi)</p>') in page
    screen, paper = page.rsplit("@media print", 1)
    assert ".selection-print { display: none; }" in screen
    assert ".selection { display: none; }" in paper and ".selection-print { display: block; }" in paper
    omitted = _render_html({"next_actions": []}, scope=scope)
    assert "<details" not in omitted and 'class="selection-print"' not in omitted


def test_html_report_carries_the_same_first_reader_wording(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    _set_manifest(run_dir, created_utc="2026-11-30T09:15:00Z")

    html_text = Path(render_report(run_dir=str(run_dir), format_name="html", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    header, body = html_text.split("</header>")
    assert header.count("<h1>acme</h1>") == 1
    for label, value in (("Provider", "Google Workspace"), ("Run", "run-1"),
                         ("Run created", "30 Nov 2026, 09:15:00 UTC"), ("Handling", "local profile (unmasked)"),
                         ("Result", "incomplete. Checks with too little evidence were left unassessed."),
                         ("Unavailable source", "google_gmail_settings (mail: invalid_scope)"),
                         ("Coverage", "1 of 2 surfaces complete. Incomplete: mail (partial)")):
        assert f"<strong>{label}:</strong> {value}" in header
        assert f"- {label}: {value}" in _PARTIAL_FIRST_READER_MD
    assert header.index("Unavailable source") < header.index("Next action") < header.index("Priorities")
    assert "Disable unapproved forwarding." in body


# W17: the HTML report as a ruled register. Literal sections in, literal markup out.

_REGISTER_SECTIONS = {
    "summary": {
        "tenant_name": "acme",
        "overall_status": "partial",
        "finding_count": 2,
        "risk": {"score": 40, "grade": "high"},
        "surface_coverage": [{"surface": "identity", "status": "complete"}, {"surface": "mail", "status": "partial"}],
        "coverage_gaps": [{"surface": "mail", "collectors": ["google_gmail_settings"], "error_classes": ["invalid_scope"]}],
    },
    "findings": [
        {
            "id": "exchange_remote_domain:Default:auto_forward_enabled",
            "rule_id": "exchange.remote_domain_auto_forward_enabled",
            "severity": "high",
            "status": "open",
            "title": "Remote domain permits automatic forwarding",
            "impact": "Mail leaves the tenant boundary.",
            "remediation": "Disable unapproved forwarding.",
            "evidence_refs": [
                {
                    "artifact_path": "normalized/exchange_policy_objects.json",
                    "record_key": "exchange_policy_object:Default",
                    "collected_at": "2026-12-02T17:47:19.770921Z",
                }
            ],
        },
        {"id": "f-2", "rule_id": "r.two", "severity": "low", "status": "resolved", "title": "No evidence row"},
    ],
    "limitations": [{"surface": "mail", "status": "partial", "message": "Gmail settings unreadable."}],
}


def test_html_report_shows_four_labelled_figures_with_metric_and_unit_apart() -> None:
    page = _render_html(_REGISTER_SECTIONS)

    assert (
        '<dl class="figures" aria-label="Key figures">'
        '<div class="figure"><dt class="figure-label">Findings</dt><dd class="figure-value">'
        '<span class="figure-metric">2</span> <span class="figure-unit">recorded</span></dd></div>'
        '<div class="figure"><dt class="figure-label">Surfaces complete</dt><dd class="figure-value">'
        '<span class="figure-metric">1</span> <span class="figure-unit">of 2</span></dd></div>'
        '<div class="figure"><dt class="figure-label">Unavailable sources</dt><dd class="figure-value">'
        '<span class="figure-metric">1</span> <span class="figure-unit">collector</span></dd></div>'
        '<div class="figure"><dt class="figure-label">Risk score</dt><dd class="figure-value">'
        '<span class="figure-metric">40</span> <span class="figure-unit">of 100</span></dd>'
        '<dd class="figure-note">high · Higher is worse</dd></div>'
        "</dl>"
    ) in page


def test_html_report_figures_name_missing_values_unavailable_never_zero() -> None:
    page = _render_html({"summary": {"tenant_name": "acme", "overall_status": "ok"}})

    unavailable = ('<dd class="figure-value figure-unavailable">Unavailable</dd>'
                   '<dd class="figure-note">Not recorded in this bundle</dd>')
    for label in ("Findings", "Surfaces complete", "Unavailable sources", "Risk score"):
        assert f'<div class="figure"><dt class="figure-label">{label}</dt>{unavailable}</div>' in page
    assert '<span class="figure-metric">0</span>' not in page


@pytest.mark.parametrize("render", [_render_html, _render_markdown])
def test_the_opening_only_breaks_down_a_total_the_severities_account_for(render) -> None:
    sections = {"summary": {"finding_count": 3, "severity_counts": {"low": 1, "critical": 2}}}
    assert "2 critical · 1 low" in render(sections)
    for counts in ({"low": 2}, {"critical": True, "high": 2}, {"other": 3}, {"critical": 4, "high": -1}):
        sections["summary"]["severity_counts"] = counts
        assert not re.search(r"\d+ (critical|low|other)", render(sections))


@pytest.mark.parametrize("render", [_render_html, _render_markdown])
def test_dates_in_the_opening_keep_precision_and_never_confuse_creation_with_evidence(render) -> None:
    manifest = {"created_utc": "2026-11-09T14:51:02.123400Z", "resumed_utc": "2026-11-10T22:30:00+05:30"}
    text = render({"manifest": manifest})
    assert "9 Nov 2026, 14:51:02.123400 UTC" in text and "10 Nov 2026, 22:30:00+05:30" in text
    assert "Run created" in text and "Resumed" in text and "Evidence as of" not in text
    for as_of, value in (("2026-10-03", "3 Oct 2026"), ("2026-02-30", "2026-02-30")):
        text = render({"manifest": {**manifest, "as_of": as_of}})
        assert "Evidence as of" in text and value in text
        assert "Run created" not in text and "Resumed" not in text


def test_html_findings_register_keeps_whole_ids_status_words_evidence_and_source_time() -> None:
    # Changed for #219: one block per finding (identity and title, severity, disposition, proof count, then impact and
    # remediation, then one subordinate row per reference whose observation time is shown once).
    page = _render_html(_REGISTER_SECTIONS)

    assert (
        '<section id="findings"><h2>Findings</h2><table class="register register-findings" tabindex="0"><thead><tr>'
        '<th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Disposition</th>'
        '<th scope="col">Proof</th></tr></thead>'
        '<tbody class="finding"><tr class="finding-row" id="finding-1"><th scope="row">'
        '<p class="row-title">Remote domain permits automatic forwarding</p><p class="finding-ids">'
        '<code class="id">exchange_remote_domain:Default:auto_forward_enabled</code> '
        '<code class="id">exchange.remote_domain_auto_forward_enabled</code></p></th>'
        '<td data-label="Severity"><span class="status status-warning">high</span></td>'
        '<td data-label="Disposition"><span class="status status-danger">open</span></td>'
        '<td class="num" data-label="Proof">1 reference</td></tr>'
        '<tr class="finding-text"><td colspan="4"><p><strong>Impact:</strong> Mail leaves the tenant boundary.</p>'
        "<p><strong>Remediation:</strong> Disable unapproved forwarding.</p></td></tr>"
        '<tr class="ref-row"><td class="ref-source"><code class="id">normalized/exchange_policy_objects.json</code> '
        '<span class="ref-key">record <code class="id">exchange_policy_object:Default</code></span></td>'
        '<td class="ref-time" colspan="3">Observed '
        '<time datetime="2026-12-02T17:47:19.770921Z">2026-12-02T17:47:19.770921Z</time></td></tr></tbody>'
        '<tbody class="finding"><tr class="finding-row" id="finding-2"><th scope="row">'
        '<p class="row-title">No evidence row</p><p class="finding-ids"><code class="id">f-2</code> '
        '<code class="id">r.two</code></p></th>'
        '<td data-label="Severity"><span class="status status-neutral">low</span></td>'
        '<td data-label="Disposition"><span class="status status-neutral">resolved (no matching waiver)</span></td>'
        '<td class="num" data-label="Proof"><span class="unavailable">Not recorded</span></td></tr>'
        '<tr class="ref-row"><td class="ref-source" colspan="4">'
        '<span class="unavailable">No evidence reference recorded</span></td></tr></tbody>'
        "</table></section>"
    ) in page
    assert page.count("2026-12-02T17:47:19.770921Z</time>") == 1, "an observation shows its time once"


def test_html_register_links_only_plain_web_addresses_and_shows_the_destination() -> None:
    page = _render_html({"limitations": [
        {"message": "see", "url": "https://learn.microsoft.com/exchange/remote-domains"},
        {"message": "bad", "url": "javascript:alert(1)"},
    ]})

    assert ('<td data-label="url"><a href="https://learn.microsoft.com/exchange/remote-domains">'
            "https://learn.microsoft.com/exchange/remote-domains</a></td>") in page
    assert '<td data-label="url">javascript:alert(1)</td>' in page
    assert 'href="javascript' not in page


def test_html_report_reads_whole_without_script_and_prints_the_first_reader_summary_first() -> None:
    page = _render_html(_REGISTER_SECTIONS)

    assert "<script" not in page.lower()
    assert page.index('<section class="first-reader">') < page.index('<dl class="figures"')
    assert page.index('<dl class="figures"') < page.index("<h2>Findings</h2>")
    assert '<a href="#findings">Findings</a>' in page
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    style = page[page.index("<style>"):page.index("</style>")]
    assert "@media print" in style.split("Auditex HTML report", 1)[1]


@pytest.mark.parametrize("value", [[], [{"title": "Action"}]])
def test_report_shortcuts_reach_each_included_section_once(value: list[dict[str, str]]) -> None:
    page = _render_html({"next_actions": value, "action_plan": value,
                         "executive_summary": {"headline": "Summary"} if value else {}})
    header = page.split("<main>")[0]
    for anchor, title in (("next-actions", "Next Actions"), ("action-plan", "Action Plan"),
                          ("executive-summary", "Executive Summary")):
        assert header.count(f'<a href="#{anchor}">{title.capitalize()}</a>') == 1
        assert page.count(f'id="{anchor}"') == 1
        assert f'<section id="{anchor}"><h2>{title}</h2>' in page


def test_report_shortcuts_leave_out_unselected_sections() -> None:
    page = _render_html({"action_plan": [{"title": "Review access"}]})
    header = page.split("<main>")[0]
    assert re.findall(r'href="#([^"]+)"', header) == ["action-plan"]
    assert header.index('class="first-reader"') < header.index('href="#action-plan"')
    assert "Key figures" not in header and "Tenant:" not in header and "Status:" not in header


@pytest.mark.parametrize(("section", "anchor"), [("next_actions", "next-actions"), ("action_plan", "action-plan")])
def test_priorities_lead_to_the_supplied_rows_even_when_two_ids_look_the_same(section: str, anchor: str) -> None:
    actions = [{"id": "masked-id", "title": title, "severity": "high"} for title in ("Z & Z", "A < B", "C", "D")]
    sections = {"summary": {"tenant_name": "North <West>"}, section: actions}
    page = _render_html(sections)
    header, body = page.split("</header>")
    assert header.count("North &lt;West&gt;") == 1 and "masked-id" not in header
    assert re.findall(r'href="#' + anchor + r'-(\d+)"', header) == ["1", "2", "3"]
    assert header.index("Z &amp; Z") < header.index("A &lt; B")
    for index, title in enumerate(("Z &amp; Z", "A &lt; B", "C"), 1):
        row = body.split(f'id="{anchor}-{index}"', 1)[1].split("</tr>", 1)[0]
        assert title in row and "masked-id" in row
    md = _render_markdown(sections)
    opening = md.split("## Priorities", 1)[1].split("\n## ", 1)[0]
    assert "1. Z & Z (high)\n2. A &lt; B (high)\n3. C (high)" in opening
    assert "masked-id" not in opening and "4. D" not in opening and "1 more" in opening


@pytest.mark.parametrize("render", [_render_html, _render_markdown])
def test_repeated_priority_titles_show_distinct_visible_accounts_but_do_not_expand_identical_masks(render) -> None:
    actions = [{"title": "Review sign-in", "affected_objects": [who]} for who in ("Admin <A", "Admin B")]
    sections = {"summary": {}, "next_actions": [*actions, {"title": "Review access", "affected_objects": ["Admin C"]}]}

    def opening() -> str:
        return render(sections).split("</header>")[0].split("## Next Actions")[0]

    text = opening()
    assert "Review sign-in · Admin &lt;A" in text and "Review sign-in · Admin B" in text
    assert "Admin C" not in text
    for action in actions:
        action["affected_objects"] = ["masked@example.com"]
    assert "masked@example.com" not in opening()


def test_mobile_table_labels_follow_the_actual_action_columns_and_keep_the_proof_source() -> None:
    page = _render_html({"action_plan": [{"title": "Review access", "status": "open", "id": "a1"}],
                         "proof_table": [{"finding_id": "a1", "artifact_path": "normalized/users.json"}]})
    action = page.split('id="action-plan"', 1)[1].split("</table>", 1)[0]
    assert re.findall(r'data-label="([^"]+)"', action) == ["Action", "Status", "ID"]
    assert 'data-label="Source"><p><code class="id">normalized/users.json</code>' in page
    assert page.count('href="#proof-table"') == page.count('id="proof-table"') == 1


def test_html_nested_mappings_read_as_fact_registers_and_mixed_lists_stay_whole() -> None:
    page = _render_html({"summary": {"assurance": {"score": 100, "grade": "complete"}, "mixed": [1, [2, 3]]}})

    assert (
        '<tr><th scope="row">assurance</th><td><table class="register register-facts"><tbody>'
        '<tr><th scope="row">grade</th><td>complete</td></tr>'
        '<tr><th scope="row">score</th><td>100</td></tr></tbody></table></td></tr>'
    ) in page
    assert '<tr><th scope="row">mixed</th><td><pre class="value">[\n  1,\n  [\n    2,\n    3\n  ]\n]</pre></td></tr>' in page


def test_html_no_findings_state_is_a_named_empty_register_and_a_zero_count() -> None:
    page = _render_html({"summary": {"finding_count": 0}, "findings": [], "proof_table": []})

    assert '<section id="findings"><h2>Findings</h2><p class="empty">No findings recorded in this bundle.</p></section>' in page
    assert '<section id="proof-table"><h2>Proof Table</h2><p class="empty">No proof rows recorded in this bundle.</p></section>' in page
    assert ('<dt class="figure-label">Findings</dt><dd class="figure-value"><span class="figure-metric">0</span> '
            '<span class="figure-unit">recorded</span></dd>') in page


def test_html_report_names_the_bundle_file_for_each_raw_reference_section_instead_of_printing_it() -> None:
    sections = {
        **_REGISTER_SECTIONS,
        "attack_paths": [{"id": "path-1", "source": "user:alice", "target": "role:global_admin"}],
        "baseline_alignment": {"frameworks": {"cis": {"controls": [{"id": "CIS-1.1"}]}}},
        "api_inventory": {"calls": [{"endpoint": "/v1.0/users", "method": "GET"}]},
        "normalized": {"users": [{"id": "user-1", "display_name": "Alice"}]},
    }
    page = _render_html(sections, citations=[
        {"artifact_path": "reports/report-pack.json", "reason": "Report pack sections used in this preview."},
        {"artifact_path": "api-inventory.json", "reason": "API inventory used in this preview."},
        {"artifact_path": "normalized/users.json", "reason": "Normalized evidence section used in this preview."},
    ])

    assert ('<section><h2>Attack Paths</h2><p class="bundle-ref">In the run bundle: '
            '<code class="id">reports/report-pack.json</code> (<code class="id">attack_paths</code>)</p></section>') in page
    # The baseline alignment shows its counts per framework; without recorded counts it shows none, never zeros.
    baseline = page[page.index("<h2>Baseline Alignment</h2>"):].split("</section>", 1)[0]
    assert baseline.count("not recorded in this bundle") == 4
    assert baseline.endswith('<p class="bundle-ref">In the run bundle: <code class="id">reports/report-pack.json</code> '
                             '(<code class="id">baseline_alignment</code>)</p>')
    assert ('<section><h2>API Calls</h2><p class="bundle-ref">In the run bundle: '
            '<code class="id">api-inventory.json</code></p></section>') in page
    assert ('<section><h2>Normalized Evidence</h2><p class="bundle-ref">In the run bundle: '
            '<code class="id">normalized/users.json</code></p></section>') in page
    for raw in ("path-1", "role:global_admin", "CIS-1.1", "/v1.0/users", "display_name"):
        assert raw not in page
    assert "<h2>Limitations</h2>" in page
    assert '<section id="findings"><h2>Findings</h2>' in page


def test_html_preview_distinguishes_missing_and_empty_findings_and_unknown_sources(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    report = run_dir / "reports" / "report-pack.json"
    payload = json.loads(report.read_text())
    payload["summary"].pop("finding_count")
    payload.pop("findings")
    report.write_text(json.dumps(payload))
    (run_dir / "findings" / "findings.json").unlink()
    (run_dir / "summary.json").write_text(json.dumps({"surface_coverage": [{"surface": "mail", "status": "partial"}]}))
    (run_dir / "live-readiness.json").write_text("{}")
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert '<dt class="figure-label">Findings</dt><dd class="figure-value figure-unavailable">Unavailable</dd>' in page
    assert '<dt class="figure-label">Unavailable sources</dt><dd class="figure-value figure-unavailable">Unavailable</dd>' in page
    (run_dir / "findings" / "findings.json").write_text("[]")
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert '<dt class="figure-label">Findings</dt><dd class="figure-value"><span class="figure-metric">0</span>' in page


def test_html_preview_uses_actual_bundle_reference_paths(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    (run_dir / "transport").mkdir()
    (run_dir / "reports" / "report-pack.json").rename(run_dir / "reports" / "alternate.json")
    (run_dir / "api-inventory.json").rename(run_dir / "transport" / "observed.json")
    _set_manifest(run_dir, report_pack_path="reports/alternate.json", api_inventory_path="transport/observed.json")
    (run_dir / "normalized" / "users.json").unlink()
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert '<code class="id">reports/alternate.json</code> (<code class="id">attack_paths</code>)' in page
    assert '<code class="id">transport/observed.json</code>' in page
    assert '<section><h2>Normalized Evidence</h2><p class="bundle-ref">No file recorded in this bundle.</p></section>' in page


def test_html_finding_evidence_keys_and_times_remain_attributed() -> None:
    page = _render_html({"findings": [{"id": "f", "evidence_refs": [
        {"artifact_path": "normalized/users.json", "record_key": "object\t", "collected_at": "2026-12-01T10:00:00Z"},
        {"artifact_path": "normalized/users.json", "record_key": "object", "collected_at": "2026-12-02T10:00:00Z"},
    ]}]})
    # Changed for #219: the key and its time are in one subordinate row, so each time stays with its own key.
    assert ('<code class="id">object&lt;U+0009&gt;</code></span></td><td class="ref-time" colspan="3">Observed '
            '<time datetime="2026-12-01T10:00:00Z">2026-12-01T10:00:00Z</time></td></tr>') in page
    assert ('<code class="id">object</code></span></td><td class="ref-time" colspan="3">Observed '
            '<time datetime="2026-12-02T10:00:00Z">2026-12-02T10:00:00Z</time></td></tr>') in page


def test_html_preview_malformed_findings_are_unavailable(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    report = run_dir / "reports" / "report-pack.json"
    payload = json.loads(report.read_text())
    payload["summary"].pop("finding_count")
    payload.pop("findings")
    report.write_text(json.dumps(payload))
    (run_dir / "findings" / "findings.json").write_text("not json")
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert '<dt class="figure-label">Findings</dt><dd class="figure-value figure-unavailable">Unavailable</dd>' in page


def test_html_preview_accepts_legacy_empty_findings_object(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    report = run_dir / "reports" / "report-pack.json"
    payload = json.loads(report.read_text())
    payload["summary"].pop("finding_count")
    payload.pop("findings")
    report.write_text(json.dumps(payload))
    (run_dir / "findings" / "findings.json").write_text('{"findings": []}')
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert '<dt class="figure-label">Findings</dt><dd class="figure-value"><span class="figure-metric">0</span>' in page


# --- #214, #215, #210: recorded, unavailable, excluded and measured-zero data in human reports --------------------


def _md(run_dir: Path, **kwargs: object) -> str:
    return preview_report(run_dir=str(run_dir), format_name="md", profile="local", **kwargs)["content"]  # type: ignore[arg-type]


def test_unavailable_findings_source_without_a_count_is_not_a_no_findings_conclusion(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    del summary["finding_count"]
    (run_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    (run_dir / "findings" / "findings.json").unlink()

    md = _md(run_dir)
    html_page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]

    assert "complete, no findings" not in md and "complete, no findings" not in html_page
    assert "complete, findings unknown" in md
    assert "- Findings: not recorded in this bundle (findings source unavailable)\n" in md
    assert "Findings source unavailable: no findings are shown and none are concluded." in md
    assert "No findings in the selected report sections." not in md


def test_measured_zero_findings_still_reads_zero(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)

    md = _md(run_dir)

    assert "- Findings: 0\n" in md
    assert "complete, no findings" in md
    assert "No findings in the selected report sections." in md


@pytest.mark.parametrize("render", [_render_html, _render_markdown])
@pytest.mark.parametrize("count", [0, 3])
def test_unavailable_findings_with_a_summary_count_name_the_source_without_claiming_a_clear_run(render, count) -> None:
    sections = {"summary": {"finding_count": count, "overall_status": "ok",
                            "surface_coverage": [{"surface": "identity", "status": "complete"}]}, "findings": []}
    text = render(sections, findings_available=False)
    assert "The findings source is unavailable. The count comes from the summary." in text
    assert "complete, no findings" not in text
    assert f"Findings: {count}\n" in text or f'<span class="figure-metric">{count}</span>' in text


@pytest.mark.parametrize("profile", ["local", "shareable"])
@pytest.mark.parametrize("format_name", ["md", "html"])
def test_a_readable_finding_prevents_a_stale_zero_from_claiming_a_clear_run(tmp_path: Path, profile: str, format_name: str) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    findings = [{"id": "finding-visible", "rule_id": "identity.global_admin_singleton",
                 "title": "Only one global administrator", "severity": "high", "status": "open"}]
    (run_dir / "findings/findings.json").write_text(json.dumps(findings), encoding="utf-8")

    document = preview_report(run_dir=str(run_dir), format_name=format_name, profile=profile)["content"]

    assert "complete, no findings" not in document
    assert "complete. Every surface was read in full." in document
    assert "identity.global_admin_singleton" in document


@pytest.mark.parametrize("choice", ["pack-only", "both", "standalone", "absent"])
def test_preview_cites_the_artifact_that_supplied_findings_and_actions(tmp_path: Path, choice: str) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    (run_dir / "reports").mkdir()
    standalone = [
        ("findings/findings.json", {"id": "standalone-finding"}),
        ("reports/action-plan.json", {"id": "standalone-action"}),
    ]
    for relative, row in standalone:
        path = run_dir / relative
        if choice in {"both", "standalone"}:
            path.write_text(json.dumps([row]), encoding="utf-8")
        else:
            path.unlink(missing_ok=True)
    _set_manifest(run_dir, report_pack_path="reports/relocated.json")
    packed = ({"findings": [{"id": "pack-finding"}], "action_plan": [{"id": "pack-action"}]}
              if choice in {"pack-only", "both"} else {"summary": {"overall_status": "ok"}})
    (run_dir / "reports/relocated.json").write_text(json.dumps(packed), encoding="utf-8")

    preview = preview_report(run_dir=str(run_dir), format_name="json", profile="local",
                             include_sections=["findings", "action_plan"])
    selected = json.loads(preview["content"])["sections"]
    citations = {row["artifact_path"] for row in preview["citations"]}
    assert selected["findings"] == ([{"id": "pack-finding"}] if choice in {"pack-only", "both"}
                                    else [standalone[0][1]] if choice == "standalone" else [])
    assert selected["action_plan"] == ([{"id": "pack-action"}] if choice in {"pack-only", "both"}
                                       else [standalone[1][1]] if choice == "standalone" else [])
    standalone_paths = {item[0] for item in standalone}
    if choice == "absent":
        assert not citations and set(preview["evidence_missing"]) == standalone_paths
    else:
        assert citations == ({"reports/relocated.json"} if choice in {"pack-only", "both"} else standalone_paths)
        assert preview["evidence_missing"] == []


@pytest.mark.parametrize("recorded", [0, 1, None])
@pytest.mark.parametrize("source", ["findings", "empty", "unavailable", "excluded"])
def test_finding_count_reconciles_only_selected_readable_evidence(recorded: int | None, source: str) -> None:
    from auditex.report_reader import _findings_count

    sections = {"summary": {"finding_count": recorded} if recorded is not None else {}}
    if source != "excluded":
        sections["findings"] = [{"id": "finding-one"}, {"id": "finding-two"}] if source == "findings" else []
    fallback_counts = {"findings": 2, "empty": 0, "unavailable": recorded, "excluded": recorded}
    expected = 1 if recorded == 1 else fallback_counts[source]

    assert _findings_count(sections, findings_available=source != "unavailable") == expected


def test_action_plan_only_selection_shows_actions_without_findings_provider_scores_or_totals(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    (run_dir / "reports" / "action-plan.json").write_text(
        json.dumps([{"id": "act-1", "severity": "high", "title": "Restrict external sharing", "remediation": "Do it."}]),
        encoding="utf-8",
    )
    report = run_dir / "reports" / "report-pack.json"
    pack = json.loads(report.read_text(encoding="utf-8"))
    pack.pop("action_plan", None)
    report.write_text(json.dumps(pack), encoding="utf-8")
    (run_dir / "run-manifest.json").write_text(json.dumps({"tenant_name": "acme"}), encoding="utf-8")

    md = _md(run_dir, include_sections=["action_plan"])

    assert "## Action Plan" in md and "Restrict external sharing" in md
    assert "## Findings" not in md and "No findings" not in md
    assert "Microsoft 365" not in md
    for invented in ("- Findings:", "- Open:", "- Risk:", "- Evidence coverage:", "- Scorecard:", "- Tenant:", "- Status:"):
        assert invented not in md
    assert "not included in this report" in md


def test_partial_run_reads_the_same_in_prose_figures_and_status(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    md = _md(run_dir)
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]

    assert "- Run status: partial\n" in md
    assert "- Result: incomplete." in md and "<strong>Result:</strong> incomplete." in page
    assert "1 of 2 surfaces complete" in md and "1 of 2 surfaces complete" in page
    assert '<span class="figure-metric">1</span> <span class="figure-unit">of 2</span>' in page


def test_next_action_points_only_at_reasons_the_report_includes(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    with_summary = _md(run_dir)
    without = _md(run_dir, exclude_sections=["summary"])

    assert "See Coverage Gaps for details." in with_summary and "## Coverage Gaps" in with_summary
    assert "## Coverage Gaps" not in without
    assert "See Coverage Gaps" not in without


def test_report_without_provider_metadata_never_acquires_a_microsoft_label(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    del manifest["platform"]
    (run_dir / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    md = _md(run_dir)

    assert "- Tenant: fabrikam\n- Provider: Not recorded\n- Run: run-9 (live)\n" in md
    assert "Microsoft" not in md
    assert preview_report(run_dir=str(run_dir), format_name="json", profile="local")["sections"]  # JSON still renders


def test_missing_validation_reads_unavailable_and_explicit_results_stay_distinct(tmp_path: Path) -> None:
    from auditex.report_handoff import _validation_summary
    from auditex.reporting import enterprise_handoff, render_enterprise_handoff_markdown

    assert _validation_summary({}, path="v.json")["status"] == "unavailable"
    assert _validation_summary({"valid": True}, path="v.json")["status"] == "pass"
    assert _validation_summary({"valid": False, "error_count": 2}, path="v.json")["status"] == "fail"
    assert _validation_summary({"valid": True, "warning_count": 1}, path="v.json")["status"] == "warn"

    run_dir = tmp_path / "run"
    _write_run(run_dir)
    md = render_enterprise_handoff_markdown(enterprise_handoff(run_dir))

    assert "- Validation: unavailable (no validation result recorded" in md
    assert "- Contract valid: unavailable (not recorded)\n" in md
    assert "- Validation: pass" not in md


def test_run_integrity_names_the_run_manifest_of_hashes_and_pack_verification_names_the_pack_checksums() -> None:
    from auditex.report_handoff import _integrity_line
    from auditex.report_pack import _render_pack_readme

    verified = _integrity_line({"status": "verified", "checked_count": 12, "unlisted_count": 2})
    assert "bundle-hashes.json" in verified and "12 files listed" in verified
    assert "The manifest omits 2 other files in the run." in verified
    assert "1 file listed" in _integrity_line({"status": "verified", "checked_count": 1})
    assert "unavailable" in _integrity_line({"status": "absent"})

    readme = _render_pack_readme({"source": {"integrity": {"status": "verified", "checked_count": 3}}})
    assert "Run integrity: verified against bundle-hashes.json" in readme
    assert "pack's own files match their checksums" in readme
    assert "The run integrity check uses the original `bundle-hashes.json`." in readme


def test_permission_ledger_without_permission_evidence_is_not_zero_missing() -> None:
    from auditex.reporting import render_permissions_ledger_markdown

    bare = render_permissions_ledger_markdown(
        {"run_dir": "r", "platform": "google_workspace", "evidence_missing": True,
         "counts": {"collectors": 1, "required_permissions": 0, "missing_permissions": 0},
         "collectors": [{"collector": "google_users", "status": "ok", "required_permissions": [],
                         "observed_permissions": [], "missing_permissions": []}]}
    )
    assert "- Platform: Google Workspace\n" in bare
    assert "- Missing permissions: not recorded in this bundle (no permission evidence; this is not zero missing)" in bare
    assert "Microsoft" not in bare

    measured = render_permissions_ledger_markdown(
        {"run_dir": "r", "platform": "m365",
         "counts": {"collectors": 1, "required_permissions": 1, "missing_permissions": 0},
         "collectors": [{"collector": "users", "status": "ok", "required_permissions": ["User.Read.All"],
                         "observed_permissions": ["User.Read.All"], "missing_permissions": []}]}
    )
    assert "- Missing permissions: 0\n" in measured


def _proof_payload(**overrides: object) -> dict:
    payload: dict = {
        "run_dir": "r", "report_pack_path": "reports/report-pack.json", "findings_source": "recorded",
        "counts": {"findings": 3, "findings_without_proof_rows": 1, "proof_rows": 4, "supported": 1,
                   "missing_evidence": 1, "unsupported": 2},
        "unsupported_claims": ["f1", "f2"],
        "proof_rows_by_rule": [{"rule_id": "R-1", "rows": 4, "max_severity": "high"}],
        "proof_table": [
            {"finding_id": "f1", "proof_status": "supported"},
            {"finding_id": "f1", "proof_status": "unsupported"},
            {"finding_id": "f2", "proof_status": "unsupported"},
            {"finding_id": "f2", "proof_status": "missing_evidence"},
        ],
    }
    payload.update(overrides)
    return payload


def test_proof_markdown_names_unsupported_and_missing_totals_and_tells_findings_from_rows() -> None:
    from auditex.reporting import render_proof_table_markdown

    md = render_proof_table_markdown(_proof_payload())

    assert "- Findings: 3\n" in md
    assert "- Proof reference rows, all rules in this run: 4 (rows are not findings; one finding can have several)\n" in md
    assert "- Rows supported: 1\n" in md and "- Rows with missing evidence: 1\n" in md
    assert "- Rows unsupported or unresolved: 2\n" in md
    assert "- Findings with no proof row: 1\n" in md  # f3 has no row
    assert "- Rows per rule (that rule only): R-1: 4\n" in md


def test_proof_markdown_tells_a_missing_findings_source_from_an_empty_register() -> None:
    from auditex.reporting import render_proof_table_markdown

    empty = {"counts": {"findings": 0, "proof_rows": 0, "supported": 0, "missing_evidence": 0, "unsupported": 0}}
    assert "- Findings: 0 (the findings register is empty)\n" in render_proof_table_markdown(
        _proof_payload(findings_source="empty", proof_table=[], unsupported_claims=[], **empty))
    for state in ("missing", "unreadable"):
        md = render_proof_table_markdown(_proof_payload(findings_source=state, proof_table=[], unsupported_claims=[], **empty))
        assert f"- Findings: unavailable (the findings source is {state}; this is not an empty register)\n" in md


def test_finding_source_state_agrees_for_legacy_pack_only_empty_missing_and_unreadable(tmp_path: Path) -> None:
    from auditex.reporting import proof_table
    from auditex.run_bundle import RunBundle

    def run(name: str) -> Path:
        path = tmp_path / name
        (path / "findings").mkdir(parents=True)
        (path / "reports").mkdir()
        (path / "run-manifest.json").write_text("{}", encoding="utf-8")
        return path

    row = {"id": "f1", "title": "t", "severity": "high"}
    legacy = run("legacy")
    (legacy / "findings" / "findings.json").write_text(json.dumps([row]), encoding="utf-8")
    pack_only = run("pack")
    (pack_only / "reports" / "report-pack.json").write_text(json.dumps({"findings": [row]}), encoding="utf-8")
    empty = run("empty")
    (empty / "findings" / "findings.json").write_text("[]", encoding="utf-8")
    missing = run("missing")
    unreadable = run("unreadable")
    (unreadable / "findings" / "findings.json").write_text("{not json", encoding="utf-8")

    states = {p.name: RunBundle(p).finding_source_state() for p in (legacy, pack_only, empty, missing, unreadable)}

    assert states == {"legacy": "recorded", "pack": "recorded", "empty": "empty", "missing": "missing",
                      "unreadable": "unreadable"}
    assert proof_table(legacy)["counts"]["findings"] == proof_table(pack_only)["counts"]["findings"] == 1
    assert proof_table(missing)["findings_source"] == "missing"


def test_report_proof_section_headline_counts_reference_rows_by_status() -> None:
    from auditex.report_reader import _proof_rows_headline

    text = _proof_rows_headline([{"proof_status": "supported"}, {"proof_status": "unsupported"}, {"proof_status": ""}])
    assert "all rules (3; rows are not findings)" in text and "supported 1" in text and "unsupported 2" in text
    assert "none recorded" in _proof_rows_headline([])


# ---------------------------------------------------------------------------------------------------------------
# #217 identity and anchors, #219 purpose-built tables, #218 opening page


def _two_similar_findings() -> dict:
    return {
        "findings": [
            {"id": "alpha-private-1", "title": "Mailbox forwarding", "severity": "high", "status": "open"},
            {"id": "beta-private-2", "title": "Mailbox forwarding", "severity": "high", "status": "open"},
        ],
        "proof_table": [
            {"finding_id": "beta-private-2", "proof_status": "supported", "artifact_path": "normalized/b.json", "record_key": "rb"},
            {"finding_id": "alpha-private-1", "proof_status": "supported", "artifact_path": "normalized/a.json", "record_key": "ra"},
            {"finding_id": "alpha-private-1", "proof_status": "missing_evidence"},
        ],
    }


def test_html_links_reach_the_right_proof_group_when_two_masked_labels_coincide() -> None:
    real = _two_similar_findings()
    links = _link_map(real)  # settled from the unmasked ids
    # What masking could do: both labels become the same text. The anchors must still tell the groups apart.
    masked = {
        "findings": [{**row, "id": "MASKED"} for row in real["findings"]],
        "proof_table": [{**row, "finding_id": "MASKED"} for row in real["proof_table"]],
    }

    page = _render_html(masked, links=links)

    assert page.count('id="finding-1"') == 1 and page.count('id="finding-2"') == 1
    assert page.count('id="proof-1"') == 1 and page.count('id="proof-2"') == 1
    proof = page[page.index("<h2>Proof Table</h2>"):]
    assert proof.index('id="proof-2"') < proof.index("normalized/b.json") < proof.index('id="proof-1"')
    assert proof.index('id="proof-1"') < proof.index("normalized/a.json")  # the alpha group follows the beta row
    assert "2 proof rows" in page and "1 proof row<" in page
    assert 'href="#proof-1"' in page and 'href="#proof-2"' in page
    assert 'href="#finding-1"' in page and 'href="#finding-2"' in page
    # Anchors carry a position, never a value from the data.
    assert "alpha-private" not in "".join(re.findall(r'(?:id|href)="[^"]*"', page))


def test_link_map_does_not_link_a_proof_row_to_an_ambiguous_or_missing_finding() -> None:
    links = _link_map({
        "findings": [{"id": "dup"}, {"id": "dup"}, {"id": "solo"}],
        "proof_table": [{"finding_id": "dup"}, {"finding_id": "solo"}, {"finding_id": "ghost"}, {}],
    })
    assert links["proof_owner"] == [None, 2, None, None]


def test_preview_html_links_each_finding_to_its_proof_group(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    assert 'id="finding-1"' in page and 'href="#finding-1"' in page
    assert 'id="proof-1"' in page and 'href="#proof-1"' in page


def test_next_actions_and_action_plan_carry_only_the_fields_they_supply() -> None:
    autopilot_rows = [
        {"id": "f1", "title": "Restrict sharing", "severity": "high", "category": "sharing", "remediation": "Do it.",
         "confidence": "high", "affected_objects": ["site:/sites/finance/Shared Documents/Q4/very/long/path"]},
        {"id": "f2", "title": "Enforce MFA", "severity": "critical", "remediation": "Enforce.", "affected_objects": []},
    ]
    page = _render_html({"next_actions": autopilot_rows, "action_plan": autopilot_rows})

    for title in ("Next Actions", "Action Plan"):
        section = page[page.index(f"<h2>{title}</h2>"):]
        section = section[:section.index("</section>")]
        heads = re.findall(r'<th scope="col">([^<]*)</th>', section)
        assert heads == ["Action", "Severity", "Scope", "ID"]
        assert "Not recorded" in section  # one action has no scope; the column exists because the other supplies it
    assert "site:/sites/finance/Shared Documents/Q4/very/long/path" in page
    for never_supplied in ("Rule", "Status", "References"):
        assert f'<th scope="col">{never_supplied}</th>' not in _render_actions_table("Next Actions", autopilot_rows)

    full = _render_actions_table("Action Plan", [{"id": "a", "title": "t", "rule_id": "r.1", "status": "open",
                                                  "evidence_refs": [{"artifact_path": "p.json", "record_key": "k",
                                                                     "collected_at": "2026-12-01T00:00:00Z"}]}])
    assert re.findall(r'<th scope="col">([^<]*)</th>', full) == ["Action", "Status", "ID", "Rule", "References"]
    assert full.count("2026-12-01T00:00:00Z</time>") == 1


def test_action_markdown_drops_columns_no_action_supplies() -> None:
    rows = [{"id": "f1", "title": "Restrict sharing", "severity": "high", "remediation": "Do it.", "affected_objects": ["a", "b"]}]
    md = _render_markdown({"next_actions": rows})
    assert "| Title | Severity | Remediation | Scope | ID |" in md
    assert "| Rule |" not in md and "Status" not in md.split("## Next Actions", 1)[1]
    assert "| a, b |" in md


def test_finding_time_appears_once_and_inherited_time_is_not_repeated_on_the_finding_row() -> None:
    page = _render_html({"findings": [{"id": "f", "title": "t", "collected_at": "2026-12-03T00:00:00Z",
                                       "evidence_refs": [{"artifact_path": "x.json", "record_key": "k"}]}]})
    assert page.count("2026-12-03T00:00:00Z</time>") == 1
    page = _render_html({"findings": [{"id": "f", "evidence_refs": [{"artifact_path": "x.json"}]}]})
    assert "Time not recorded" in page


def test_long_paths_pointers_and_unresolved_reasons_stay_complete_and_quantities_align() -> None:
    long_path = "normalized/" + "very-long-segment/" * 12 + "users.json"
    pointer = "/records/" + "0/" * 30 + "value"
    reason = "The record key did not match any record in the artifact after normalisation; " * 3
    page = _render_html({"proof_table": [{"finding_id": "f", "proof_status": "unsupported", "artifact_path": long_path,
                                          "json_pointer": pointer, "unresolved_reason": reason.strip()}],
                         "findings": [{"id": "f", "evidence_refs": [{"artifact_path": long_path}]}]})
    assert long_path in page and pointer in page and reason.strip() in page
    assert '<td class="num" data-label="Proof"><a href="#proof-1">1 proof row</a></td>' in page
    css = Path(__file__).resolve().parents[1].joinpath("src/auditex/report_assets/report.css").read_text(encoding="utf-8")
    assert ".register .num { text-align: right; font-variant-numeric: tabular-nums;" in css
    assert ".register-proof td, .register-proof th" in css and "overflow-wrap: anywhere" in css


def test_heterogeneous_records_group_by_shape_and_nested_markdown_values_read_as_groups() -> None:
    table = _register_table([{"surface": "mail", "status": "partial"}, {"surface": "id", "status": "ok"},
                             {"collector": "teams", "error": "denied"}])
    assert table.startswith('<div class="register-groups">') and table.count("<table") == 2
    assert "Not recorded" not in table
    same = _register_table([{"a": 1, "b": 2}, {"a": 3, "b": 4}])
    assert same.count("<table") == 1

    assert _markdown_value(["a", "b"]) == "a, b"
    grouped = _markdown_value([{"surface": "mail", "n": 1}, {"surface": "id", "n": 2}])
    assert grouped == "n: 1; surface: mail<br>n: 2; surface: id"
    assert _markdown_value({"x": [1, 2], "y": {"k": "v"}}) == "x: 1, 2<br>y: k: v"
    assert _markdown_value([]) == r"\[\]"
    assert "<br>" not in _markdown_value("plain") and "|" not in _markdown_value({"a": "x|y"}).replace("\\|", "")


def test_ce_plus_page_uses_the_report_shell_and_keeps_requirement_outcome_and_proof_together() -> None:
    from auditex.reporting import render_ce_plus_html, render_ce_plus_markdown

    payload = {
        "disclaimer": "Practice only.", "run": {"platform": "m365", "as_of": "2026-12-01", "evidence_age_days": 2,
                                                "evidence_collected_utc": "2026-11-29T08:00:00Z"},
        "evidence_quality": {}, "next_actions": [],
        "requirements": [{"theme": "firewalls", "title": "Boundary firewall", "requirement_id": "ce.fw.1",
                          "requirement_status": "not_met", "evidence_state": "gap_observed",
                          "evidence_flags": ["stale"], "proof_still_needed": ["Rule export"],
                          "evidence_observed": {"rules_evaluated": 1, "rules_mapped": 2, "rules_with_gap": 1,
                                                "finding_ids": ["f1"], "open_finding_count": 1},
                          "evidence_limits": "Only one rule maps."}],
        "assessor_tests": [], "source": {}, "ranking_formula": "x",
    }
    page = render_ce_plus_html(payload)
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    assert '<header class="band">' in page and "<main>" in page and 'class="register register-findings"' in page
    for anchor in ("quality", "next-proof", "requirements", "assessor-tests"):
        assert f'href="#{anchor}"' in page and page.count(f'id="{anchor}"') == 1
    assert 'class="register register-practice"' in page
    row = page[page.index('<tbody class="finding">'):]
    row = row[:row.index("</tbody>")]
    assert "Boundary firewall (ce.fw.1)" in row and "not met" in row and "Rule export" in row
    assert 'data-label="Outcome"' in row and 'data-label="Proof still needed"' in row
    assert "<strong>Evidence limits:</strong> Only one rule maps." in row

    md = render_ce_plus_markdown(payload)
    for text in ("29 Nov 2026, 08:00:00 UTC", "2 days old on 1 Dec 2026"):
        assert text in page and text in md
    group = md.split("#### Boundary firewall (ce.fw.1)", 1)[1].split("\n## ", 1)[0]
    assert "- Outcome: not met; evidence gap observed" in group and "- Proof still needed: Rule export" in group
    assert "| Requirement |" not in md


def _gap_sections(count: int) -> dict:
    collectors = [f"collector_{i}" for i in range(count)]
    return {
        "summary": {"tenant_name": "acme", "overall_status": "partial", "finding_count": 1,
                    "surface_coverage": [{"surface": "mail", "status": "partial"}],
                    "coverage_gaps": [{"surface": "mail", "collectors": collectors, "error_classes": ["denied"]}]},
        "findings": [{"id": "f1", "title": "Fix it", "severity": "high"}],
        "next_actions": [{"id": "f1", "title": "Fix it", "severity": "high"}],
    }


def test_opening_names_the_limiting_source_and_recovery_before_optional_narrative_with_the_full_gap_count() -> None:
    lines = _first_reader_lines(_gap_sections(7), "md")
    labels = [label for label, _ in lines]
    assert labels.index("Result") < labels.index("Unavailable source") < labels.index("Next action") < labels.index("Coverage")
    assert "Check collector_0" in dict(lines)["Next action"] and "See Coverage Gaps" in dict(lines)["Next action"]
    assert any("2 more, 7 unavailable in all." in value for _, value in lines)

    md = _render_markdown({**_gap_sections(2), "executive_summary": {"headline": "Long narrative"},
                           "technical_appendix": {"mapping": "x"}, "citation_summary": {"n": 1}})
    assert md.index("- Tenant:") < md.index("- Date:") < md.index("- Result:")
    assert md.index("- Next action:") < md.index("## Next Actions") < md.index("## Executive Summary")
    assert md.index("## Next Actions") < md.index("## Technical Appendix") < md.index("## Citation Summary")


def test_first_evidence_pointer_supports_the_priority_action_or_is_labelled_general() -> None:
    sections = _gap_sections(1)
    sections["proof_table"] = [{"finding_id": "other", "artifact_path": "normalized/other.json", "record_key": "o"},
                               {"finding_id": "f1", "artifact_path": "normalized/f1.json", "record_key": "r1",
                                "proof_status": "supported"}]
    assert _first_reader_evidence_line(sections) == ("Evidence for priority 1", "normalized/f1.json, record r1", 1)

    sections["proof_table"] = [{"finding_id": "other", "artifact_path": "normalized/other.json"}]
    assert _first_reader_evidence_line(sections) == ("Coverage evidence", "normalized/other.json. No verified link to priority 1.", None)

    sections["findings"] = [{"id": "f1"}, {"id": "f1"}]  # an id two findings share names no single finding
    sections["proof_table"] = [{"finding_id": "f1", "artifact_path": "normalized/f1.json", "proof_status": "supported"}]
    assert _first_reader_evidence_line(sections)[0] == "Coverage evidence"


@pytest.mark.parametrize("format_name", ["md", "html"])
@pytest.mark.parametrize("case", ["unsupported", "stale", "mixed", "reversed", "missing_finding"])
def test_preview_attributes_the_priority_only_to_resolved_support(tmp_path: Path, format_name: str, case: str) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    path = run_dir / "reports/report-pack.json"
    pack = json.loads(path.read_text(encoding="utf-8"))
    (support,) = pack["proof_table"]
    unsupported = {**support, "proof_status": "unsupported", "artifact_path": "summary.json"}
    stale = {**support, "json_pointer": "/records/9999"}
    if case == "missing_finding":
        pack["findings"] = [pack["findings"][1]]
    pack["proof_table"] = {
        "unsupported": [unsupported], "stale": [stale], "mixed": [unsupported, stale, support],
        "reversed": [support, stale, unsupported], "missing_finding": [support],
    }[case]
    path.write_text(json.dumps(pack), encoding="utf-8")

    preview = preview_report(run_dir=str(run_dir), format_name=format_name, profile="local")["content"]

    if case in {"mixed", "reversed"}:
        assert "Evidence for priority 1" in preview and "normalized/users.json, record user:alice" in preview
        assert "No verified link to priority 1" not in preview
        if format_name == "html":
            number = 3 if case == "mixed" else 1
            assert f'href="#reference-{number}"' in preview.split("</header>")[0]
            target = preview.split(f'id="reference-{number}"', 1)[1].split("</tr>", 1)[0]
            assert "normalized/users.json" in target and "/records/9999" not in target
    else:
        assert "Evidence for priority 1" not in preview
        assert "Coverage evidence" in preview and "No verified link to priority 1" in preview
        assert 'href="#reference-' not in preview


def test_priority_actions_keep_the_supplied_order_and_the_disclaimer_and_sections_stay_in_both_formats(tmp_path: Path) -> None:
    sections = _gap_sections(1)
    sections["next_actions"] = [{"id": "z", "title": "Zeta first", "severity": "low"},
                                {"id": "a", "title": "Alpha second", "severity": "critical"},
                                {"id": "m", "title": "M"}, {"id": "n", "title": "N"}]
    priority = _render_markdown(sections).split("## Priorities\n\n", 1)[1].split("\n## ", 1)[0]
    assert priority.startswith("1. Zeta first (low)\n2. Alpha second (critical)\n3. M\n\n1 more in Next Actions.")
    assert "4. N" not in priority

    run_dir = tmp_path / "run"
    _write_run(run_dir)
    md = _md(run_dir)
    page = preview_report(run_dir=str(run_dir), format_name="html", profile="local")["content"]
    from auditex.reporting import REPORT_DISCLAIMER

    assert REPORT_DISCLAIMER in md
    assert escape(REPORT_DISCLAIMER) in page
    for heading in ("Executive Summary", "Technical Appendix", "Reviewer Index"):
        assert f"## {heading}" in md and f"<h2>{heading}</h2>" in page


def test_html_and_markdown_name_the_controls_that_were_not_assessed_with_their_reasons() -> None:
    sections = {"baseline_alignment": {"frameworks": {"cisa_scuba": {
        "version": "v1", "status_counts": {"fail": 1, "accepted_risk": 0, "pass": 0, "not_assessed": 2},
        "controls": [
            {"control_id": "MS.AAD.1.1v1", "status": "not_assessed", "rule_statuses": [
                {"rule_id": "a", "status": "not_assessed", "reason": "collector_not_complete:conditional_access"}]},
            {"control_id": "MS.AAD.3.1v1", "status": "not_assessed", "not_assessed_reasons": ["evidence_missing:x"]},
            {"control_id": "MS.AAD.7.1v1", "status": "fail"},
        ]}}}}

    page = _render_html(sections)
    assert page.count('class="register register-baseline"') == 2
    for shown in ('data-label="not_assessed">2<', "collector_not_complete:conditional_access", "MS.AAD.1.1v1",
                  "evidence_missing:x", "MS.AAD.3.1v1"):
        assert shown in page
    assert "MS.AAD.7.1v1" not in page

    md = _render_markdown(sections)
    assert "| cisa_scuba | collector_not_complete:conditional_access | MS.AAD.1.1v1 |" in md
    assert "| cisa_scuba | evidence_missing:x | MS.AAD.3.1v1 |" in md


def _set_findings(run_dir: Path, findings: list[dict]) -> None:
    path = run_dir / "reports" / "report-pack.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["findings"] = findings
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.parametrize("profile", ["local", "shareable"])
def test_a_lapsed_acceptance_reads_as_open_in_markdown_html_and_csv(tmp_path: Path, profile: str) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    ensure_pseudonym_key(run_dir)

    def accepted(name: str, waiver: dict | None) -> dict:
        return {"id": name, "rule_id": f"rule.{name}", "title": name, "severity": "high", "status": "accepted_risk",
                **({"waiver": {"rule_id": f"rule.{name}", "owner": "o", "reason": "r", **waiver}} if waiver is not None else {})}

    _set_findings(run_dir, [accepted("lapsed", {"expires_on": "2020-01-31"}), accepted("stands", {"expires_on": "2999-01-31"}),
                            accepted("edited", None)])

    texts = {fmt: preview_report(run_dir=str(run_dir), format_name=fmt, profile=profile)["content"] for fmt in ("md", "html", "csv")}

    for fmt in ("md", "html"):
        for shown in ("accepted_risk (waiver expired 2020-01-31)", "accepted_risk (waiver expires 2999-01-31)",
                      "accepted_risk (no matching waiver)"):
            assert shown in texts[fmt], (fmt, shown)
    assert "- Accepted risk: 1 finding. 2 more are open again" in texts["md"]
    rows = {row["title"]: row for row in csv.DictReader(io.StringIO(texts["csv"]))}
    assert {name: (rows[name]["status"], rows[name]["disposition"], rows[name]["waiver_expires_on"])
            for name in ("lapsed", "stands", "edited")} == {
        "lapsed": ("accepted_risk", "open", "2020-01-31"),
        "stands": ("accepted_risk", "accepted", "2999-01-31"),
        "edited": ("accepted_risk", "open", ""),
    }


def test_every_format_says_that_the_run_fails_its_integrity_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from gate_support import offline_run

    from auditex.cli import main

    run_dir = offline_run(tmp_path)
    sentence = "The run folder behind this report fails its integrity check: 1 artifact(s) changed"
    formats = ("json", "md", "html", "csv", "sarif", "oscal")
    for fmt in formats:
        result = preview_report(run_dir=str(run_dir), format_name=fmt, profile="local")
        assert result["integrity"]["status"] == "verified" and sentence not in result["content"], fmt

    path = next(iter(sorted((run_dir / "normalized").glob("*.json"))))
    path.write_text(path.read_text(encoding="utf-8")[:-5], encoding="utf-8")

    for fmt in formats:
        result = preview_report(run_dir=str(run_dir), format_name=fmt, profile="local")
        assert result["integrity"]["status"] == "mismatch", fmt
        assert f"normalized/{path.name}" in result["evidence_missing"], fmt
        if fmt == "json":
            assert json.loads(result["content"])["integrity"] == result["integrity"]
        else:
            assert sentence in result["content"], fmt
    assert main(["report", "render", str(run_dir), "--format", "csv", "--output", str(tmp_path / "x.csv")]) == 0
    printed = capsys.readouterr()
    assert json.loads(printed.out)["integrity"]["status"] == "mismatch"
    assert "warning: the run folder fails its integrity check: 1 artifact(s) changed" in printed.err


def test_a_policy_assessment_that_cannot_be_used_is_named_and_an_absent_one_is_not(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    notice = "The policy assessment of this run (model_assessment.json) could not be used"

    def report(fmt: str, **kwargs: object) -> dict:
        return preview_report(run_dir=str(run_dir), format_name=fmt, profile="local", **kwargs)

    assert notice not in report("md")["content"] and "policy_assessment_unusable" not in report("json")["content"]

    (run_dir / "model_assessment.json").write_text('{"run_id": "run-1", "policies": []}', encoding="utf-8")

    for fmt in ("md", "html"):
        result = report(fmt)
        assert notice in result["content"] and "model_assessment.json" in result["evidence_missing"], fmt
    assert json.loads(report("json")["content"])["policy_assessment_unusable"] is True
    assert notice in report("csv")["content"]
    assert notice not in report("md", exclude_sections=["policy_explanations"])["content"]


def test_the_permission_ledger_gives_a_plain_total_only_when_every_collector_was_checked(tmp_path: Path) -> None:
    from auditex.reporting import permissions_ledger, render_permissions_ledger_markdown

    def ledger(*rows: dict) -> tuple[dict, str]:
        run_dir = tmp_path / "run"
        run_dir.mkdir(exist_ok=True)
        (run_dir / "run-manifest.json").write_text('{"platform": "google_workspace"}', encoding="utf-8")
        (run_dir / "audit-plan.json").write_text('{"evidence_gates": []}', encoding="utf-8")
        (run_dir / "api-inventory.json").write_text(json.dumps({"declared_collectors": [
            {"required_permissions": ["scope.a"], "observed_permissions": [], "missing_permissions": [], **row}
            for row in rows]}), encoding="utf-8")
        payload = permissions_ledger(run_dir)
        return payload, render_permissions_ledger_markdown(payload)

    proven = {"collector": "google_users", "status": "supported_exact_scope"}
    _, text = ledger(proven)
    assert "- Missing permissions: 0\n" in text and "| scope.a | not recorded | none |" in text

    replayed = {"collector": "google_drive", "status": "offline_sample"}
    throttled = {"collector": "google_groups", "status": "partial", "reason": "runtime_endpoint_block"}
    refused = {"collector": "google_gmail", "status": "blocked_by_scope", "missing_permissions": ["scope.a"]}
    payload, text = ledger(proven, replayed, throttled, refused)
    assert "- Missing permissions: 1 known to be missing; not checked for 2 of 4 collectors (this is not zero missing)\n" in text
    assert payload["counts"]["collectors_with_unchecked_permissions"] == 2


def test_a_code_span_shows_its_text_as_typed() -> None:
    from auditex.report_text import _markdown_code

    assert _markdown_code("auditex report render <run-dir> --format md") == "`auditex report render <run-dir> --format md`"
    assert _markdown_code("a `b` c") == "``a `b` c``"
    assert _markdown_code("line\nbreak") == "`line<U+000A>break`"


def test_the_registers_name_the_affected_objects_and_html_lists_the_most_severe_first() -> None:
    findings = [
        {"id": "a", "title": "Low one", "severity": "low", "status": "open", "affected_objects": ["host-7"]},
        {"id": "b", "title": "Zeta", "severity": "critical", "status": "open"},
        {"id": "c", "title": "Alpha", "severity": "critical", "status": "open", "affected_objects": ["mail-1", "mail-2"]},
    ]
    proof = [{"finding_id": "c", "artifact_path": "normalized/users.json", "proof_status": "supported"}]
    page = _render_html({"findings": findings, "proof_table": proof})

    # Each block keeps the anchor of its finding, so the link from the proof table still reaches it.
    assert re.findall(r'<tr class="finding-row" id="(finding-\d)">', page) == ["finding-3", "finding-2", "finding-1"]
    first = page.split('id="finding-3"', 1)[1].split("</tbody>", 1)[0]
    assert "mail-1" in first and "mail-2" in first and 'href="#proof-3"' in first and 'href="#finding-3"' in page
    md = _render_markdown({"findings": findings})
    assert md.index("### Alpha") < md.index("### Zeta") < md.index("### Low one")
    assert "Affected: host-7" in md.split("### Low one", 1)[1]


def test_markdown_keeps_the_finding_and_its_remedy_together_before_the_reference_sections() -> None:
    row = {"id": "case-74", "rule_id": "example.rule", "title": "External mail", "severity": "high",
           "status": "open", "impact": "Mail can leave.", "remediation": "Check the rule."}
    md = _render_markdown({"technical_appendix": {"source": "file"}, "findings": [row]})
    finding = md.split("## Findings", 1)[1].split("## Technical Appendix", 1)[0]
    assert "### External mail" in finding and "Severity: high" in finding and "Status: open" in finding
    assert finding.index("Mail can leave.") < finding.index("Check the rule.") < finding.index("case-74")
    assert "example.rule" in finding and "## Technical Appendix" not in md.split("## Findings", 1)[0]


@pytest.mark.parametrize("render", [_render_html, _render_markdown])
def test_executive_summary_labels_known_fields_and_preserves_extra_ones(render) -> None:
    summary = {"tenant_name": "fabrikam", "open_count": 1, "coverage_gap_count": 3,
               "top_findings": [{"title": "External mail", "id": "case-74", "confidence": "high"}],
               "other_detail": {"some_key": "original value"}}
    text = render({"executive_summary": summary})
    assert "Open findings" in text and "Coverage gaps" in text and "Top findings" in text
    assert "open_count" not in text and "coverage_gap_count" not in text
    assert text.index("External mail") < text.index("case-74") and "high" in text
    assert "other_detail" in text and "some_key" in text and "original value" in text


def test_markdown_counts_what_it_cuts_and_names_the_files_of_sections_it_does_not_print(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    (run_dir / "live-readiness.json").write_text(
        json.dumps({"trust_level": "partial", "cannot_trust": [f"c{number}" for number in range(8)]}), encoding="utf-8")
    text = preview_report(run_dir=str(run_dir), format_name="md", profile="local")["content"]

    assert "- Cannot trust: c0, c1, c2, c3, c4 (and 3 more not listed)" in text
    assert "## Normalized Evidence\n\nIn the run bundle: normalized/users.json" in text
    assert "## Manifest\n\nIn the run bundle: run-manifest.json" in text
    left_out = preview_report(run_dir=str(run_dir), format_name="md", profile="local", exclude_sections=["normalized"])
    assert "## Normalized Evidence" not in left_out["content"]


@pytest.mark.parametrize("profile", ["local", "shareable"])
def test_only_the_json_report_loads_the_normalized_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile: str,
) -> None:
    from auditex import report_render

    run_dir = tmp_path / "run"
    _write_run(run_dir)
    (run_dir / "normalized" / "bounded_samples.json").write_text(json.dumps({"kind": "bounded_samples", "records": [
        {"collector": "security", "list": "signIns", "rows_collected": 500, "sample_limit": 500}]}), encoding="utf-8")
    loaded: dict[str, set[str]] = {}
    real = report_render._select_sections

    def select(bundle: dict, **kwargs: object) -> dict:
        loaded[fmt] = set(bundle["sections"]["normalized"])
        return real(bundle, **kwargs)

    monkeypatch.setattr(report_render, "_select_sections", select)
    for fmt in ("json", "md", "html", "csv", "sarif", "oscal"):
        content = preview_report(run_dir=str(run_dir), format_name=fmt, profile=profile)["content"]
        assert "signIns" in content.replace("\\", ""), fmt  # the list cut at its row limit is still named
        if fmt == "json":
            users = json.loads(content)["sections"]["normalized"]["users"]
            assert users["kind"] == "users"
            if profile == "local":
                assert users["records"] == [{"key": "user:1", "display_name": "Alice"}]
            else:
                (user,) = users["records"]
                assert user["key"] == "user:1" and isinstance(user["display_name"], str) and user["display_name"]
    assert loaded.pop("json") == {"users", "bounded_samples"}
    assert set(map(frozenset, loaded.values())) == {frozenset({"bounded_samples"})}
