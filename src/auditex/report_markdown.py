"""The Markdown report."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from azure_tenant_audit.breach import report as breach_report
from azure_tenant_audit.output_redaction import PROFILE_CUSTOMER_PACK
from azure_tenant_audit.waivers import is_accepted_status

from .collector_scope import RunScope
from .report_ledgers import (
    _ledger_summary_lines,
    _observed_ledger_markdown,
    _pack_evidence_note,
    _safety_lines,
)
from .report_policies import (
    UNUSABLE_ASSESSMENT_NOTICE,
    _assessment_unusable,
    _policy_explanations_heading,
    _unexplained_policies,
    _unexplained_policy_text,
)
from .report_reader import (
    _AUDITOR_SCORE_TITLE,
    _BUNDLE_REFERENCES,
    _SCORE_NOTES,
    _bundle_reference_paths,
    _detection_heading,
    _disposition_at,
    _findings_count,
    _first_reader_lines,
    _framework_rows,
    _not_assessed_rows,
    _proof_rows_headline,
    _shown_data,
    _status_text,
)
from .report_text import (
    DATA_NOT_INCLUDED,
    DATA_NOT_RECORDED,
    REPORT_DISCLAIMER,
    _dict_rows,
    _mapping,
    _markdown_cell,
    _markdown_code,
    _markdown_plain,
    _markdown_value,
    _plural_word,
    _text,
    markdown_inline,
)


def _append_local_answer_markdown(lines: list[str], payload: Mapping[str, Any]) -> None:
    """The local answer as Auditex prints it, line for line, every line escaped."""
    text = payload.get("text")
    if not isinstance(text, str) or not text:
        return
    lines.extend(["", "## Local answer", ""])
    for block in text.rstrip("\n").split("\n\n"):
        lines.append("  \n".join(_markdown_plain(line) for line in block.split("\n")))
        lines.append("")


def _append_policy_explanations_markdown(lines: list[str], rows: list[dict[str, Any]], heading: Any = None) -> None:
    left_out, left_out_note = _unexplained_policies(heading)
    if not rows and not left_out and not _assessment_unusable(heading):
        return
    title, note = _policy_explanations_heading(heading)
    lines.extend(["", f"## {title}", ""])
    if _assessment_unusable(heading):
        lines.extend([UNUSABLE_ASSESSMENT_NOTICE, ""])
    if note:
        lines.extend([note, ""])
    if left_out:
        lines.extend([left_out_note, "", *(f"- {_markdown_plain(_unexplained_policy_text(row))}" for row in left_out), ""])
    for row in rows:
        explainer = row["explainer"]
        verdict = row["verdict"].replace("_", " ").capitalize()
        lines.extend([f"### {_markdown_plain(row['policy_id'])} - {_markdown_plain(verdict)}", "",
                      "**What this means**", "", _markdown_plain(explainer["explanation"]), "",
                      "**What to do**", ""])
        if explainer["remediation_steps"]:
            lines.extend(f"{index}. {_markdown_plain(step)}"
                         for index, step in enumerate(explainer["remediation_steps"], 1))
        else:
            lines.append("No actions recorded.")
        lines.append("")


def _append_mapping_markdown(lines: list[str], title: str, payload: Mapping[str, Any]) -> None:
    if not payload:
        return
    note = [_SCORE_NOTES[title], ""] if title in _SCORE_NOTES else []
    lines.extend(["", f"## {title}", "", *note, "| Field | Value |", "| --- | --- |"])
    for key in sorted(payload):
        lines.append(f"| {_markdown_cell(key)} | {_markdown_value(payload[key])} |")


def _append_baseline_alignment_markdown(lines: list[str], payload: Mapping[str, Any]) -> None:
    if not payload:
        return
    frameworks = _mapping(payload.get("frameworks"))
    framework_rows = _framework_rows(payload)
    _append_rows_markdown(
        lines,
        "Baseline Alignment",
        framework_rows,
        (
            ("Framework", "framework"),
            ("Version", "version"),
            ("Fail", "fail"),
            ("Accepted risk", "accepted_risk"),
            ("Pass", "pass"),
            ("Not assessed", "not_assessed"),
        ),
    )
    not_assessed = _not_assessed_rows(payload)
    if not_assessed:
        _append_rows_markdown(lines, "Controls Not Assessed", not_assessed,
                              (("Framework", "framework"), ("Reason", "reason"), ("Controls", "control_ids")))
    _append_cyber_essentials_markdown(lines, _mapping(frameworks.get("cyber_essentials")))
    secure_score = _mapping(payload.get("secure_score"))
    if secure_score:
        _append_rows_markdown(
            lines,
            "Secure Score Reconciliation",
            _dict_rows(secure_score.get("controls")),
            (
                ("Control profile", "control_profile_id"),
                ("Microsoft score", "microsoft_score"),
                ("Max", "microsoft_max_score"),
                ("Microsoft state", "microsoft_state"),
                ("Auditex", "auditex_state"),
                ("Agreement", "agreement"),
            ),
        )


def _append_cyber_essentials_markdown(lines: list[str], section: Mapping[str, Any]) -> None:
    """Per-requirement table for the ``cyber_essentials`` baseline. Requirements Auditex cannot judge show their status, never a verdict."""
    if not section:
        return
    rows = []
    for control in _dict_rows(section.get("controls")):
        evidence = _mapping(control.get("evidence"))
        supporting = {
            str(status.get("rule_id"))
            for status in _dict_rows(control.get("rule_statuses"))
            if status.get("confidence") == "supporting"
        }
        # A row whose rules were not evaluated says why, so an empty reason never hides a collector that did not complete.
        reasons = [str(item) for item in control.get("not_assessed_reasons") or []]
        reason = ": ".join(part for part in (_text(control.get("reason")), ", ".join(reasons)) if part)
        limits = " ".join(
            part
            for part in (
                _text(control.get("evidence_limits")),
                f"CE+ test: {_text(control.get('ce_plus_test'))}." if control.get("ce_plus_test") else "",
            )
            if part
        )
        rows.append(
            {
                "requirement": control.get("control_id"),
                "title": control.get("title"),
                "requirement_status": control.get("requirement_status"),
                "status": control.get("status"),
                "reason": reason,
                "rules": ", ".join(
                    f"{rule} (supporting)" if rule in supporting else str(rule) for rule in control.get("rule_ids") or []
                )
                or "none",
                "evaluated": f"{evidence.get('rules_evaluated', 0)}/{evidence.get('rules_mapped', 0)}",
                "open_findings": control.get("open_finding_count", 0),
                # Only a failure carries a confidence: whether a rule that tests the named condition fails it.
                "confidence": control.get("confidence") or "",
                "evidence_limits": limits,
                "citation": control.get("citation"),
            }
        )
    _append_rows_markdown(
        lines,
        "Cyber Essentials Requirements",
        rows,
        (
            ("Requirement", "requirement"),
            ("Title", "title"),
            ("Requirement status", "requirement_status"),
            ("Status", "status"),
            ("Reason", "reason"),
            ("Rules", "rules"),
            ("Rules evaluated", "evaluated"),
            ("Open findings", "open_findings"),
            ("Confidence", "confidence"),
            ("Evidence limits", "evidence_limits"),
            ("Document heading", "citation"),
        ),
    )
    lines.extend(
        [
            "",
            "Confidence applies to a failing requirement: `full` when a failing rule tests the condition the requirement "
            "names for the audited tenant, `partial` when every failing rule is a proxy or a subset of it. Rules marked "
            "supporting in the rule list never decide a requirement.",
        ]
    )
    document = " ".join(
        part
        for part in (
            _text(section.get("document_title")) or _text(section.get("title")),
            f"(effective {_text(section.get('effective_date'))})" if section.get("effective_date") else "",
            _text(section.get("document_url")),
        )
        if part
    )
    lines.extend(["", f"Source: {_markdown_cell(document)}", "", _markdown_cell(section.get("disclaimer"))])


def _append_rows_markdown(
    lines: list[str],
    title: str,
    rows: list[dict[str, Any]],
    columns: tuple[tuple[str, str], ...],
) -> None:
    lines.extend(["", f"## {title}", ""])
    headers = [header for header, _ in columns]
    lines.append("| " + " | ".join(headers) + " |")
    lines.append("| " + " | ".join("---" for _ in columns) + " |")
    if not rows:
        lines.append("| " + " | ".join(["No rows", *("" for _ in columns[1:])]) + " |")
        return
    for row in rows:
        lines.append("| " + " | ".join(_markdown_value(row.get(field)) for _, field in columns) + " |")


_ACTION_MARKDOWN_COLUMNS = (
    ("ID", "id"), ("Severity", "severity"), ("Rule", "rule_id"), ("Status", "status"), ("Title", "title"),
    ("Remediation", "remediation"), ("Scope", "affected_objects"), ("References", "_references"),
)
_ACTION_MARKDOWN_DEFAULT = ("ID", "Severity", "Title", "Remediation")


def _action_markdown_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], tuple[tuple[str, str], ...]]:
    """Action rows with one readable references field, and only the columns the actions supply."""
    derived = []
    for row in rows:
        refs = [
            f"{_text(ref.get('artifact_path')).strip() or 'artifact not recorded'}"
            + (f" record {_text(ref.get('record_key')).strip()}" if _text(ref.get("record_key")).strip() else "")
            for ref in _dict_rows(row.get("evidence_refs"))
            if _text(ref.get("artifact_path")).strip() or _text(ref.get("record_key")).strip()
        ]
        derived.append({**row, "_references": refs})
    if not derived:
        return derived, tuple(column for column in _ACTION_MARKDOWN_COLUMNS if column[0] in _ACTION_MARKDOWN_DEFAULT)
    columns = tuple(column for column in _ACTION_MARKDOWN_COLUMNS
                    if any(row.get(column[1]) not in (None, "", [], {}) for row in derived))
    return derived, columns or tuple(column for column in _ACTION_MARKDOWN_COLUMNS if column[0] == "Title")


def _append_reviewer_index_markdown(lines: list[str], payload: Mapping[str, Any]) -> None:
    reviewer_index = dict(payload) if isinstance(payload, Mapping) else {}
    if not reviewer_index:
        return
    lines.extend(["", "## Reviewer Index", ""])
    start_here = _dict_rows(reviewer_index.get("start_here"))
    if start_here:
        lines.append("### Start Here")
        lines.append("")
        for row in start_here:
            lines.append(
                f"- {_markdown_code(row.get('section'))}: {_markdown_cell(row.get('reason'))}"
            )
        lines.append("")
    prove_this = _dict_rows(reviewer_index.get("prove_this"))
    if prove_this:
        lines.append("### Prove This")
        lines.append("")
        lines.append("| Finding | Severity | Proof | Artifact | Record |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in prove_this:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_value(row.get("finding_id")),
                        _markdown_value(row.get("severity")),
                        _markdown_value(row.get("proof_status")),
                        _markdown_value(row.get("artifact_path")),
                        _markdown_value(row.get("record_key")),
                    ]
                )
                + " |"
            )
        lines.append("")
    known_limits = _dict_rows(reviewer_index.get("known_limits"))
    if known_limits:
        lines.append("### Known Limits")
        lines.append("")
        for row in known_limits:
            lines.append(f"- {_markdown_cell(row.get('status'))}: {_markdown_cell(row.get('message'))}")
        lines.append("")


def _markdown_fact_lines(selected_sections: Mapping[str, Any], findings_available: bool,
                         dispositions: list[str] | None = None) -> list[str]:
    """The fact lines under "Read this first": each states what the report recorded, or why it has nothing to show.

    A report that selects neither the summary nor the manifest (an action-plan-only export, say) states no tenant,
    status, totals or scores at all; a value missing from an included summary reads as not recorded, never as 0.
    """
    summary = _mapping(selected_sections.get("summary"))
    if "summary" not in selected_sections:
        return []
    risk = _mapping(summary.get("risk"))
    assurance = _mapping(summary.get("assurance"))
    scorecard = _mapping(summary.get("provider_scorecard"))
    findings_total = _findings_count(selected_sections, findings_available)

    def grade_score(block: Mapping[str, Any]) -> str:
        grade = _shown_data(block.get("grade"))
        score = block.get("score")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return f"{grade} / {DATA_NOT_RECORDED}" if block.get("grade") else DATA_NOT_RECORDED
        return f"{grade} / {score}"

    if findings_total is not None:
        findings_text = str(findings_total)
    elif "findings" in selected_sections:
        findings_text = f"{DATA_NOT_RECORDED} (findings source unavailable)"
    else:
        findings_text = DATA_NOT_INCLUDED
    # Accepted risk is counted from the findings the report includes, as the gate and the SARIF export count it; with no
    # readable findings it is not stated.
    accepted_line = []
    if findings_available and "findings" in selected_sections:
        claimed = [_disposition_at(row, position, dispositions)
                   for position, row in enumerate(_dict_rows(selected_sections.get("findings")))
                   if is_accepted_status(row.get("status"))]
        accepted, lapsed = claimed.count("accepted"), claimed.count("open")
        accepted_line = [f"- Accepted risk: {_plural_word(accepted, 'finding')}" + (
            f"; {lapsed} more {'is' if lapsed == 1 else 'are'} open again because no valid waiver stands behind "
            f"{'it' if lapsed == 1 else 'them'} (not in the count of open findings, which is from the run)" if lapsed else "")]
    return [
        f"- Tenant: {_markdown_cell(_text(summary.get('tenant_name'), 'unknown'))}",
        f"- Status: {_markdown_cell(_text(summary.get('overall_status'), 'unknown'))}",
        f"- Findings: {_markdown_cell(findings_text)}",
        f"- Open: {_markdown_cell(_shown_data(summary.get('open_count'), count=True))}",
        *accepted_line,
        f"- Risk: {_markdown_cell(grade_score(risk))} (higher is worse)",
        f"- Evidence coverage: {_markdown_cell(grade_score(assurance))}",
        f"- Scorecard: {_markdown_cell(grade_score(scorecard))}",
    ]


def _render_markdown(selected_sections: dict[str, Any], *, policy_heading: Any = None,
                     findings_available: bool = True, profile: str | None = None,
                     temporary_key: bool = False, sampled: Iterable[str] = (), unjudged: str = "",
                     states: Iterable[dict[str, Any]] = (), dispositions: list[str] | None = None,
                     integrity_warning: str = "", citations: Iterable[Mapping[str, Any]] = (),
                     scope: RunScope | None = None, resolved_priority_rows: frozenset[int] | None = None) -> str:
    summary = _mapping(selected_sections.get("summary"))
    findings = _dict_rows(selected_sections.get("findings"))
    proof_rows = _dict_rows(selected_sections.get("proof_table"))
    live_readiness = _mapping(summary.get("live_readiness"))
    api_inventory = _mapping(selected_sections.get("api_inventory"))
    api_calls = _dict_rows(api_inventory.get("observed_calls"))
    surface_coverage = _dict_rows(summary.get("surface_coverage"))
    coverage_gaps = _dict_rows(summary.get("coverage_gaps"))

    lines = [
        "# Auditex Report",
        "",
        REPORT_DISCLAIMER,
        "",
        "## Read this first",
        "",
        *([f"- Integrity: {_markdown_cell(integrity_warning)}"] if integrity_warning else []),
        *(f"- {label}: {_markdown_cell(text)}" for label, text in _first_reader_lines(
            selected_sections, "md", findings_available, profile, temporary_key, sampled, unjudged, states, scope, resolved_priority_rows)),
        "",
    ]
    lines.pop()
    lines.extend(_markdown_fact_lines(selected_sections, findings_available, dispositions))
    if live_readiness:
        lines.append(f"- Live readiness: {_markdown_cell(_text(live_readiness.get('trust_level'), 'unknown'))}")
        cannot_trust = live_readiness.get("cannot_trust") or []
        if cannot_trust:
            more = f" (and {len(cannot_trust) - 5} more not listed)" if len(cannot_trust) > 5 else ""
            lines.append("- Cannot trust: " + ", ".join(_markdown_cell(item) for item in cannot_trust[:5]) + more)
    lines.append("")
    if surface_coverage:
        lines.append(
            "- Coverage: "
            + ", ".join(f"{_markdown_cell(row.get('surface'))}: {_markdown_cell(row.get('status'))}" for row in surface_coverage)
        )
        lines.append("")
    _append_local_answer_markdown(lines, _mapping(selected_sections.get("local_answer")))
    # The decision summary and the short reader lists come first; the long narrative and the technical mappings
    # (executive summary, technical appendix, citation summary) follow the priority actions.
    _append_reviewer_index_markdown(lines, _mapping(selected_sections.get("reviewer_index")))
    if "limitations" in selected_sections:
        _append_rows_markdown(
            lines,
            "Limitations",
            _dict_rows(selected_sections.get("limitations")),
            (("Surface", "surface"), ("Status", "status"), ("Message", "message"), ("Collectors", "collectors")),
        )
    if "next_actions" in selected_sections:
        action_rows, action_columns = _action_markdown_rows(_dict_rows(selected_sections.get("next_actions")))
        _append_rows_markdown(lines, "Next Actions", action_rows, action_columns)
    _append_mapping_markdown(lines, "Executive Summary", _mapping(selected_sections.get("executive_summary")))
    _append_mapping_markdown(lines, "Technical Appendix", _mapping(selected_sections.get("technical_appendix")))
    _append_mapping_markdown(lines, "Citation Summary", _mapping(selected_sections.get("citation_summary")))
    _append_mapping_markdown(lines, "License Profile", _mapping(selected_sections.get("license_profile")))
    _append_mapping_markdown(lines, _AUDITOR_SCORE_TITLE, _mapping(selected_sections.get("auditor_score")))
    if "attack_paths" in selected_sections:
        _append_rows_markdown(
            lines,
            "Attack Paths",
            _dict_rows(selected_sections.get("attack_paths")),
            (("ID", "id"), ("Severity", "severity"), ("Summary", "summary"), ("Stages", "stage_count")),
        )
    _append_mapping_markdown(lines, "Control Simulator", _mapping(selected_sections.get("control_simulator")))
    if "baseline_alignment" in selected_sections:
        _append_baseline_alignment_markdown(lines, _mapping(selected_sections.get("baseline_alignment")))
    _append_policy_explanations_markdown(lines, _dict_rows(selected_sections.get("policy_explanations")),
                                         policy_heading)
    _append_mapping_markdown(lines, "Report QA", _mapping(selected_sections.get("report_qa")))
    if "detection_coverage" in selected_sections:
        detection = _mapping(selected_sections.get("detection_coverage"))
        _append_rows_markdown(
            lines,
            f"Detection Coverage ({_markdown_cell(_detection_heading(detection))})",
            _dict_rows(detection.get("signals")),
            (("Signal", "title"), ("Status", "status"), ("Reason", "reason"), ("Why it matters", "why_it_matters")),
        )
    if "breach_sweep" in selected_sections:
        lines.extend(breach_report.render_markdown_lines(_mapping(selected_sections.get("breach_sweep")),
                                                         inline=markdown_inline))
    if "public_footprint" in selected_sections:
        footprint = _mapping(selected_sections.get("public_footprint"))
        _append_rows_markdown(
            lines,
            "Public Footprint (informational)",
            _dict_rows(footprint.get("domains")),
            (("Domain", "domain"), ("Authentication", "authentication_type"), ("Discovery", "discovery_status")),
        )
    if coverage_gaps:
        lines.extend(["## Coverage Gaps", ""])
        for gap in coverage_gaps:
            error_classes = ", ".join(_text(item) for item in gap.get("error_classes") or [])  # escaped below
            detail = f" ({error_classes})" if error_classes else ""
            lines.append(f"- {_markdown_cell(gap.get('severity'))}: {_markdown_cell(gap.get('message'))}{_markdown_cell(detail)}")
        lines.append("")
    if "action_plan" in selected_sections:
        action_rows, action_columns = _action_markdown_rows(_dict_rows(selected_sections.get("action_plan")))
        _append_rows_markdown(lines, "Action Plan", action_rows, action_columns)
    if "findings" in selected_sections:
        lines.extend(
            [
                "",
                "## Findings",
                "",
                "| ID | Rule | Severity | Status | Title | Affected | Impact | Remediation |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        if not findings_available:
            lines.append("|  |  |  |  | Findings source unavailable: no findings are shown and none are concluded. |  |  |  |")
        elif findings:
            for position, row in enumerate(findings):
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _markdown_cell(row.get("id")),
                            _markdown_cell(row.get("rule_id")),
                            _markdown_cell(row.get("severity")),
                            _markdown_cell(_status_text(row, _disposition_at(row, position, dispositions))),
                            _markdown_cell(row.get("title")),
                            _markdown_value(row.get("affected_objects") or ""),
                            _markdown_cell(row.get("impact")),
                            _markdown_cell(row.get("remediation")),
                        ]
                    )
                    + " |"
                )
        else:
            lines.append("|  |  |  |  | No findings in the selected report sections. |  |  |  |")

    if "proof_table" in selected_sections:
        lines.extend(
            [
                "",
                "## Proof Table",
                "",
                _proof_rows_headline(proof_rows),
                "",
                *([_pack_evidence_note(()), ""] if profile == PROFILE_CUSTOMER_PACK else []),
                "| Finding | Rule | Proof | Collector | Artifact | Record | Pointer |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        if proof_rows:
            for row in proof_rows:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _markdown_cell(row.get("finding_id") or row.get("id")),
                            _markdown_cell(row.get("rule_id")),
                            _markdown_cell(row.get("proof_status")),
                            _markdown_cell(row.get("collector")),
                            _markdown_cell(row.get("artifact_path")),
                            _markdown_cell(row.get("record_key")),
                            _markdown_cell(row.get("json_pointer")),
                        ]
                    )
                    + " |"
                )
        else:
            lines.append("|  |  | No proof rows in this bundle. |  |  |  |  |")

    if api_inventory:
        safety = _mapping(api_inventory.get("safety"))
        counts = _mapping(api_inventory.get("counts"))
        lines.extend(
            [
                "",
                "## API Calls",
                "",
                f"- Declared calls: {_markdown_cell(counts.get('observed_calls', len(api_calls)))} (collector coverage rows: what the collectors report having run)",
                *_safety_lines(safety),
                *_ledger_summary_lines(api_inventory),
                "",
                "### Declared calls",
                "",
                "| Collector | Method | Endpoint | Status | Items | Data class |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        if api_calls:
            for call in api_calls:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _markdown_cell(call.get("collector")),
                            _markdown_cell(call.get("method")),
                            _markdown_cell(call.get("endpoint")),
                            _markdown_cell(call.get("status")),
                            _markdown_cell(call.get("item_count")),
                            _markdown_cell(call.get("data_class")),
                        ]
                    )
                    + " |"
                )
        else:
            lines.append("|  |  | No declared calls in this bundle. |  |  |  |")
        lines.extend(_observed_ledger_markdown(api_inventory, level="###"))

    if "blockers" in selected_sections and _dict_rows(selected_sections.get("blockers")):
        lines.extend(["", "## Blockers", ""])
        for blocker in _dict_rows(selected_sections.get("blockers")):
            lines.append(f"- {_markdown_cell(blocker.get('collector') or blocker.get('id') or 'blocker')}: {_markdown_cell(blocker.get('message') or blocker.get('error'))}")
    _append_mapping_markdown(lines, "Replay Context", _mapping(selected_sections.get("replay_context")))
    # Not printed here: the run folder holds them in full.
    for key in ("normalized", "manifest"):
        if key in selected_sections:
            paths = _bundle_reference_paths(key, citations)
            lines.extend(["", f"## {_BUNDLE_REFERENCES[key][0]}", "",
                          "In the run bundle: " + ", ".join(_markdown_cell(path) for path in paths) if paths
                          else "No file recorded in this bundle."])

    return "\n".join(lines) + "\n"
