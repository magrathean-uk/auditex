from __future__ import annotations

import json
from pathlib import Path

from auditex.exporters import list_exporters, run_exporter
from auditex.reporting import load_section_registry, preview_report, render_report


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
    (run_dir / "summary.json").write_text(
        json.dumps({"collectors": [], "assurance": {"grade": "usable", "score": 75}}),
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
    summary_payload = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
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


def test_load_section_registry_includes_core_sections() -> None:
    rows = load_section_registry()
    ids = {row["id"] for row in rows}
    assert {
        "summary",
        "executive_summary",
        "reviewer_index",
        "findings",
        "proof_table",
        "action_plan",
        "api_inventory",
        "normalized",
        "report_qa",
    }.issubset(ids)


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
    assert "Risk: high / 40" in md_content
    assert "Evidence coverage: usable / 75" in md_content
    assert "Scorecard: usable / 80" in md_content
    assert "Live readiness: partial" in md_content
    assert "Cannot trust: google_gmail_settings" in md_content
    assert "## Executive Summary" in md_content
    assert "## Reviewer Index" in md_content
    assert "### Start Here" in md_content
    assert "### Prove This" in md_content
    assert "### Known Limits" in md_content
    assert "read_only_audit_default" in md_content
    assert "## Next Actions" in md_content
    assert "## Auditor Score" in md_content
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
    assert "Mail leaves the tenant boundary." in html_content
    assert "Disable unapproved forwarding." in html_content
    assert "Proof Table" in html_content
    assert "user:alice" in html_content
    assert "Executive Summary" in html_content
    assert "Reviewer Index" in html_content
    assert "Report QA" in html_content
    assert "admin.directory.users.list" in html_content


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


def test_run_exporter_uses_builtin_renderer(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    result = run_exporter(name="html", run_dir=str(run_dir))

    assert result["name"] == "html"
    assert result["artifacts"][0]["path"].endswith(".html")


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


_PARTIAL_FIRST_READER_MD = """## Read this first

- Result: incomplete. Some reads were blocked or skipped; every rule that could not be judged from complete data is reported as not_assessed, never as a pass.
- Scope: Google Workspace tenant acme, run run-1
- Date: 2026-11-30T09:15:00Z (run created)
- Coverage: 1 of 2 surfaces complete; not complete: mail (partial)
- Unavailable source: google_gmail_settings (mail: invalid_scope)
- Next action: restore the read for google_gmail_settings and run the audit again; until then every rule that depends on it stays not_assessed. Coverage Gaps below gives the reason for each.
- Evidence: normalized/users.json, record user:alice
"""

_CLEAR_FIRST_READER_MD = """## Read this first

- Result: complete, no findings. Every surface was read in full and no rule raised a finding within this scope and date; an empty result from complete reads, not a skipped check.
- Scope: Microsoft 365 tenant fabrikam, run run-9 (live)
- Date: 2026-11-28T08:00:00Z (run created)
- Coverage: 2 of 2 surfaces complete
- Evidence: summary.json (coverage per surface)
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
    assert "## Read this first" in first_screen
    assert "Unavailable source: google_gmail_settings" in first_screen
    assert md.index("## Read this first") < md.index("- Tenant: acme")
    assert md.index("## Read this first") < md.index("Disable unapproved forwarding.")


def test_clear_report_opens_with_status_scope_and_date(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_clear_run(run_dir)

    md = Path(render_report(run_dir=str(run_dir), format_name="md", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert _CLEAR_FIRST_READER_MD in md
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

    assert (
        "- Result: unknown. The run status is not recorded, so treat every result below as incomplete; "
        "no rule is shown as a pass on that basis.\n" in md
    )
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


_SECTION_GAP_FIRST_READER_MD = """## Read this first

- Result: incomplete. Some reads were blocked or skipped; every rule that could not be judged from complete data is reported as not_assessed, never as a pass.
- Scope: Microsoft 365 tenant fabrikam, run run-9 (live)
- Date: 2026-11-28T08:00:00Z (run created)
- Coverage: 1 of 2 surfaces complete; not complete: mail (partial)
- Unavailable source: exchange (mail: section_cut)
- Next action: restore the read for exchange and run the audit again; until then every rule that depends on it stays not_assessed.
- Evidence: summary.json (coverage per surface)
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

    assert (
        "- Result: unknown. Coverage per surface is not recorded in this bundle, so treat every result below as "
        "incomplete; no rule is shown as a pass on that basis. No findings from what was read is not a clear result.\n"
        "- Scope: Microsoft 365 tenant fabrikam, run run-9 (live)\n"
    ) in md
    assert "- Coverage: not recorded in this bundle\n" in md
    assert "Result: complete" not in md


def test_html_next_action_names_a_section_the_html_report_has(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)

    html_text = Path(render_report(run_dir=str(run_dir), format_name="html", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert (
        "<li><strong>Next action:</strong> restore the read for google_gmail_settings and run the audit again; until "
        "then every rule that depends on it stays not_assessed. Summary (coverage_gaps) below gives the reason for "
        "each.</li>"
    ) in html_text
    assert "Coverage Gaps below" not in html_text
    assert "<h2>Summary</h2>" in html_text


def test_html_report_carries_the_same_first_reader_wording(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run(run_dir)
    _set_manifest(run_dir, created_utc="2026-11-30T09:15:00Z")

    html_text = Path(render_report(run_dir=str(run_dir), format_name="html", profile="local")["output_path"]).read_text(
        encoding="utf-8"
    )

    assert (
        '<section class="first-reader"><h2>Read this first</h2><ul>'
        "<li><strong>Result:</strong> incomplete. Some reads were blocked or skipped; every rule that could not be "
        "judged from complete data is reported as not_assessed, never as a pass.</li>"
        "<li><strong>Scope:</strong> Google Workspace tenant acme, run run-1</li>"
        "<li><strong>Date:</strong> 2026-11-30T09:15:00Z (run created)</li>"
        "<li><strong>Coverage:</strong> 1 of 2 surfaces complete; not complete: mail (partial)</li>"
        "<li><strong>Unavailable source:</strong> google_gmail_settings (mail: invalid_scope)</li>"
    ) in html_text
    assert html_text.index("Read this first") < html_text.index("<strong>Tenant:</strong>")
    assert html_text.index("Read this first") < html_text.index("Disable unapproved forwarding.")
