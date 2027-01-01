"""What a report says before its sections: the first-reader lines, the proof and coverage headlines and how a finding counts today."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

from azure_tenant_audit.bundle_integrity import integrity_failed
from azure_tenant_audit.detection_coverage import describe_signal_counts
from azure_tenant_audit.waivers import (
    has_expired_waiver,
    has_matching_waiver,
    is_accepted_status,
    waiver_expiry,
)

from .collector_scope import PROBE_RESULT, RunScope
from .report_text import (
    _SEVERITY_RANK,
    DATA_NOT_INCLUDED,
    DATA_NOT_RECORDED,
    _dict_rows,
    _is_count,
    _mapping,
    _markdown_cell,
    _provider_label,
    _text,
)

# Two report sections whose figures are easily read as the tenant's security result: the title, and what they measure.
_AUDITOR_SCORE_TITLE = "Evidence quality score (not a security rating)"
_SCORE_NOTES = {
    _AUDITOR_SCORE_TITLE: (
        "This measures the completeness and quality of the evidence on a scale of 0 to 100. "
        "A high score does not mean that the tenant is secure."
    ),
    "Control Simulator": (
        "The simulator adds points for each open finding. Its current_risk_score has no upper limit. "
        "The report's risk score runs from 0 to 100."
    ),
}


def _framework_rows(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The controls of each framework counted by status, as the Markdown and HTML reports show them."""
    rows = []
    frameworks = _mapping(payload.get("frameworks"))
    for key in sorted(frameworks):
        entry = _mapping(frameworks.get(key))
        counts = _mapping(entry.get("status_counts"))
        missing = 0 if counts else DATA_NOT_RECORDED
        rows.append({"framework": key, "version": entry.get("version"),
                     **{status: counts.get(status, missing) for status in ("fail", "accepted_risk", "pass", "not_assessed")}})
    return rows


def _not_assessed_rows(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The controls of each framework that were not judged, those with the same recorded reasons together."""
    rows = []
    frameworks = _mapping(payload.get("frameworks"))
    for key in sorted(frameworks):
        by_reason: dict[str, list[str]] = {}
        for control in _dict_rows(_mapping(frameworks.get(key)).get("controls")):
            if control.get("status") != "not_assessed":
                continue
            # A Cyber Essentials row gives its reasons itself; a row of another framework leaves them with its rules.
            listed = control.get("not_assessed_reasons")
            reasons = [_text(control.get("reason")), *(_text(item) for item in (listed if isinstance(listed, list) else []))]
            if not any(reasons):
                reasons = [_text(rule.get("reason")) for rule in _dict_rows(control.get("rule_statuses"))
                           if rule.get("status") == "not_assessed"]
            reason = "; ".join(sorted({item for item in reasons if item})) or DATA_NOT_RECORDED
            by_reason.setdefault(reason, []).append(_text(control.get("control_id")))
        rows.extend({"framework": key, "reason": reason, "control_ids": by_reason[reason]} for reason in sorted(by_reason))
    return rows


_EXECUTIVE_LABELS = {
    "tenant_name": "Tenant", "overall_status": "Run status", "quality": "Audit quality",
    "finding_count": "Findings", "open_count": "Open findings", "severity_counts": "Findings by severity",
    "blocker_count": "Blockers", "coverage_gap_count": "Coverage gaps", "top_findings": "Top findings",
}
_TOP_FINDING_COLUMNS = (("Title", "title"), ("Severity", "severity"), ("Confidence", "confidence"), ("ID", "id"))


def _executive_rows(payload: Mapping[str, Any]) -> tuple[list[tuple[str, str, Any]], list[dict[str, Any]]]:
    """Keep extra fields and unfamiliar row shapes intact when displaying the executive summary."""
    top = payload.get("top_findings")
    rows = _dict_rows(top)
    keys = [key for _, key in _TOP_FINDING_COLUMNS]
    allowed = set(keys)
    if rows and len(rows) == len(top) and all(row and row.keys() <= allowed for row in rows):
        rows = [{key: row[key] for key in keys if key in row} for row in rows]
    else:
        rows = []
    ordered = [key for key in _EXECUTIVE_LABELS if key in payload]
    ordered.extend(sorted(payload.keys() - _EXECUTIVE_LABELS.keys()))
    facts = [(key, _EXECUTIVE_LABELS.get(key, key), payload[key]) for key in ordered if key != "top_findings" or not rows]
    return facts, rows


def _ordered_findings(rows: Iterable[Mapping[str, Any]]) -> list[tuple[int, Mapping[str, Any]]]:
    """Both registers keep the original row numbers for proof and waiver lookups after sorting."""
    return sorted(enumerate(rows), key=lambda row: (
        _SEVERITY_RANK.get(_text(row[1].get("severity")).strip().lower(), 99), _text(row[1].get("title")).casefold()))


_FIRST_READER_SOURCE_LIMIT = 5


def _shown_data(value: Any, *, included: bool = True, count: bool = False) -> str:
    """Text for one value in a human report: the recorded value (a measured ``0`` stays ``0``), else why it is absent.

    ``included`` is False when the section that would carry the value is not part of this report; an included
    section whose value is missing reads as not recorded, never as zero.
    """
    if not included:
        return DATA_NOT_INCLUDED
    if count and not _is_count(value):
        return DATA_NOT_RECORDED
    if value is None or (isinstance(value, str) and not value.strip()):
        return DATA_NOT_RECORDED
    return _text(value)


def _findings_count(selected_sections: Mapping[str, Any], findings_available: bool = True) -> int | None:
    """Use the recorded count and let included, readable findings overrule a recorded zero.

    None means the count is unknown: the findings section is excluded, or its source is missing or unreadable, so an
    empty list in the selection is a fallback and not a measurement.
    """
    count = _mapping(selected_sections.get("summary")).get("finding_count")
    if _is_count(count) and count > 0:
        return count
    if findings_available and "findings" in selected_sections:
        return len(_dict_rows(selected_sections.get("findings")))
    return count if _is_count(count) else None


def _severity_breakdown(summary: Mapping[str, Any], total: int | None) -> str:
    """Show the recorded breakdown only when it accounts for the displayed total."""
    counts = _mapping(summary.get("severity_counts"))
    if not counts or not all(key in _SEVERITY_RANK and _is_count(n) for key, n in counts.items()):
        return ""
    if sum(counts.values()) != total:
        return ""
    return " · ".join(f"{counts[key]} {key}" for key in _SEVERITY_RANK if counts.get(key))


def _first_reader_coverage_rows(selected_sections: Mapping[str, Any], key: str) -> list[dict[str, Any]]:
    """Coverage rows (``surface_coverage`` or ``coverage_gaps``) from the summary section, else the manifest section."""
    summary = _mapping(selected_sections.get("summary"))
    if key in summary:
        return _dict_rows(summary.get(key))
    return _dict_rows(_mapping(selected_sections.get("manifest")).get(key))


def _product_name(value: Any) -> str:
    # Product names only: anything else in the file is not repeated, whatever the report's profile.
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.\-]{1,80}", value) else "unnamed"


def _sampled_rows(sections: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Each list the run read only up to a row limit it chose (``normalized/bounded_samples.json``)."""
    records = _mapping(_mapping(sections.get("normalized")).get("bounded_samples")).get("records")
    return [{"collector": _product_name(row.get("collector")), "list": _product_name(row.get("list")),
             **{key: row[key] for key in ("rows_collected", "sample_limit") if _is_count(row.get(key))}}
            for row in _dict_rows(records)]


def _sampled_lists(rows: Iterable[Mapping[str, Any]]) -> list[str]:
    """Each sampled list (``_sampled_rows``) as one phrase."""
    return [f"{row['collector']}.{row['list']} ({_shown_data(row.get('rows_collected'), count=True)} rows read"
            + (f", limit {row['sample_limit']}" if "sample_limit" in row else "") + ")" for row in rows]


def _collector_states(summary: Mapping[str, Any]) -> list[dict[str, str]]:
    """The recorded status of each collector, for a report that leaves the summary section out."""
    return [{key: _product_name(row.get(key)) for key in ("name", "status", "error_class") if row.get(key)}
            for row in _dict_rows(summary.get("collectors"))]


def _gap_collectors(gap: Mapping[str, Any], states: list[dict[str, Any]]) -> dict[str, list[str]]:
    """The collectors of a coverage gap that were not read in full, each with its own error classes.

    A gap names every collector of its surface, also those that finished; ``unread_collectors`` names the others. A
    bundle written before that field needs the collector statuses (``states``) and the section and list gaps the gap
    records to tell them apart; without them every named collector is kept.
    """
    unread = {
        _text(row.get("collector")): [item for item in row.get("error_classes") or [] if isinstance(item, str)]
        for row in _dict_rows(gap.get("unread_collectors")) if _text(row.get("collector")).strip()
    }
    if unread:
        return unread
    names = [item for item in gap.get("collectors") or [] if isinstance(item, str) and item.strip()]
    shared = [item for item in gap.get("error_classes") or [] if isinstance(item, str)]
    rows = {_text(row.get("name")): row for row in states}
    own: dict[str, list[str]] = {}
    for part in [*_dict_rows(gap.get("section_gaps")), *_dict_rows(gap.get("truncated_lists"))]:
        classes = own.setdefault(_text(part.get("collector")), [])
        classes.extend(item for item in part.get("error_classes") or [] if isinstance(item, str) and item not in classes)
    affected = [name for name in names if name in own or name not in rows or rows[name].get("status") != "ok"]
    if not affected or not any(name in rows for name in names):
        return dict.fromkeys(names, shared)
    found = {}
    for name in affected:
        classes = list(own.get(name, []))
        error_class = _mapping(rows.get(name)).get("error_class")
        if isinstance(error_class, str) and error_class and error_class not in classes:
            classes.append(error_class)
        # The classes of the surface belong to a collector only when it is the only one they can come from.
        found[name] = classes or (shared if len(affected) == 1 else [])
    return found


def _first_reader_unavailable(selected_sections: Mapping[str, Any],
                              states: Iterable[dict[str, Any]] = ()) -> list[tuple[str, str]]:
    """Each collector the run could not read in full, by its exact id, with the surface and error class known for it."""
    summary = _mapping(selected_sections.get("summary"))
    states = _dict_rows(summary.get("collectors")) or list(states)
    details: dict[str, list[str]] = {}
    gap_errors: dict[str, set[str]] = {}

    def add(collector: Any, detail: str) -> None:
        if not isinstance(collector, str) or not collector.strip():
            return
        notes = details.setdefault(collector.strip(), [])
        if detail and detail not in notes:
            notes.append(detail)

    for gap in _first_reader_coverage_rows(selected_sections, "coverage_gaps"):
        surface = _text(gap.get("surface"))
        for collector, error_classes in _gap_collectors(gap, states).items():
            classes = ", ".join(error_classes)
            gap_errors.setdefault(collector, set()).update(error_classes)
            if surface == collector:
                add(collector, classes)
            else:
                add(collector, f"{surface}: {classes}" if surface and classes else surface or classes)
    for blocker in _dict_rows(selected_sections.get("blockers")):
        collector = _text(blocker.get("collector")).strip()
        error = _text(blocker.get("error_class"))
        if error not in gap_errors.get(collector, ()):
            add(blocker.get("collector"), error if error != "unknown" else "")
    for collector in _mapping(summary.get("live_readiness")).get("cannot_trust") or []:
        add(collector, "")
    return [(collector, "; ".join(notes)) for collector, notes in details.items()]


def _first_reader_evidence(selected_sections: Mapping[str, Any]) -> str:
    for row in _dict_rows(selected_sections.get("proof_table")):
        artifact = _text(row.get("artifact_path")).strip()
        if artifact:
            record = _text(row.get("record_key")).strip()
            return f"{artifact}, record {record}" if record else artifact
    for row in _dict_rows(_mapping(selected_sections.get("reviewer_index")).get("start_here")):
        artifact = _text(row.get("artifact_path")).strip()
        if artifact:
            return artifact
    if _first_reader_coverage_rows(selected_sections, "surface_coverage"):
        source = "summary.json" if "surface_coverage" in _mapping(selected_sections.get("summary")) else "run-manifest.json"
        return f"{source} (coverage per surface)"
    return "No reference recorded"


_FIRST_READER_ACTION_LIMIT = 3


def _first_reader_actions(selected_sections: Mapping[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """The supplied priority actions, in the order they were supplied, and the section that lists them in full.

    Next Actions is the run's own short priority list. Use the Action Plan when Next Actions has no rows in this report.
    """
    for key, title in (("next_actions", "Next Actions"), ("action_plan", "Action Plan")):
        rows = _dict_rows(selected_sections.get(key))
        if rows:
            return rows, title
    return [], ""


def _priorities(sections: Mapping[str, Any]) -> tuple[str, list[tuple[str, str]], int]:
    """Distinguish repeated titles by the same single affected object the action shows, after masking."""
    if "summary" not in sections and "manifest" not in sections:
        return "", [], 0
    rows, where = _first_reader_actions(sections)
    shown = []
    for row in rows[:_FIRST_READER_ACTION_LIMIT]:
        title = _text(row.get("title")).strip() or _text(row.get("remediation")).strip() or "Untitled action"
        scope = row.get("affected_objects") or row.get("scope")
        if isinstance(scope, list) and len(scope) == 1:
            scope = scope[0]
        shown.append((title, _text(row.get("severity")).strip(), scope.strip() if isinstance(scope, str) else ""))
    items = []
    for title, severity, scope in shown:
        if scope and any(other == title and value != scope for other, _, value in shown):
            title = f"{title} · {scope}"
        items.append((title, severity))
    return where, items, len(rows) - len(items)


def _priority_proof_rows(selected_sections: Mapping[str, Any]) -> tuple[str, list[tuple[int, dict[str, Any]]]]:
    actions, _ = _first_reader_actions(selected_sections)
    finding_id = _text(actions[0].get("id")) if actions else ""
    owners = [row for row in _dict_rows(selected_sections.get("findings")) if _text(row.get("id")) == finding_id]
    if not finding_id.strip() or len(owners) != 1:
        return finding_id, []
    return finding_id, [
        (index, row) for index, row in enumerate(_dict_rows(selected_sections.get("proof_table")))
        if row.get("proof_status") == "supported" and _text(row.get("artifact_path")).strip()
        and _text(row.get("finding_id") or row.get("id")) == finding_id
    ]


def _first_reader_evidence_line(
    selected_sections: Mapping[str, Any], resolved_priority_rows: frozenset[int] | None = None,
) -> tuple[str, str, int | None]:
    """The opening evidence label, pointer and exact supporting proof row, if any.

    A pointer is tied to the first priority action only when a proof row names that action's finding, and that
    finding is the only one with the id; any other pointer is labelled general coverage evidence, so a reader is
    never led to think an unrelated record proves the action.
    """
    _, candidates = _priority_proof_rows(selected_sections)
    supporting = [(_text(row.get("artifact_path")).strip(), _text(row.get("record_key")).strip(), index)
                  for index, row in candidates if resolved_priority_rows is None or index in resolved_priority_rows]
    if supporting:
        artifact, record, index = min(supporting)
        pointer = f"{artifact}, record {record}" if record else artifact
        return "Evidence for priority 1", pointer, index
    pointer = _first_reader_evidence(selected_sections)
    actions, _ = _first_reader_actions(selected_sections)
    if actions:
        return "Coverage evidence", f"{pointer}. No verified link to priority 1.", None
    return "Coverage evidence", pointer, None


def _first_reader_reason_section(selected_sections: Mapping[str, Any], format_name: str) -> str:
    """Which included section explains the gaps. Only HTML renders the manifest as a register."""
    summary = _mapping(selected_sections.get("summary"))
    if _dict_rows(summary.get("coverage_gaps")):
        return "summary"
    if "blockers" in selected_sections and _dict_rows(selected_sections.get("blockers")):
        return "blockers"
    if format_name == "html" and _dict_rows(_mapping(selected_sections.get("manifest")).get("coverage_gaps")):
        return "manifest"
    return ""


_MASKING_READER_LINE = (
    "A masked value replaces a recorded identifier. A run-local placeholder such as <redacted-text> or <run-dir> "
    "hides text or a path. Auditex marks absent evidence as unavailable or not recorded."
)
_TEMPORARY_KEY_READER_LINE = (
    "These labels are not stable across sessions. Run `auditex report prepare-key RUN_DIR` before comparing exports."
)


def _masking_reader_lines(temporary_key: bool) -> list[tuple[str, str]]:
    """What a shareable reader needs before the first register: the temporary-key warning, then the three kinds of gap."""
    return [*([("Pseudonym key", _TEMPORARY_KEY_READER_LINE)] if temporary_key else []),
            ("Reading masked values", _MASKING_READER_LINE)]


def _report_date(value: str) -> str:
    """Use a readable calendar date in the opening. Keep the recorded time, precision and offset."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?", value):
        return value
    try:
        day = datetime.fromisoformat(value)
    except ValueError:
        return value
    month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()[day.month - 1]
    date = f"{day.day} {month} {day.year}"
    if len(value) == 10:
        return date
    return f"{date}, {value[11:].replace('Z', ' UTC')}"


def _run_details(sections: Mapping[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    """The tenant for the heading and the labels for the selected run. These labels are not product field names."""
    if "summary" not in sections and "manifest" not in sections:
        return "", []
    summary = _mapping(sections.get("summary"))
    manifest = _mapping(sections.get("manifest"))
    platform = _text(manifest.get("platform") or summary.get("platform")
                     or _mapping(summary.get("provider_scorecard")).get("platform")).strip()
    tenant = _text(summary.get("tenant_name") or manifest.get("tenant_name")).strip()
    details = [("Provider", _provider_label(platform) if platform else "Not recorded")]
    run_id = _text(summary.get("run_id") or manifest.get("run_id")).strip()
    mode = _text(manifest.get("mode")).strip()
    if run_id:
        details.append(("Run", f"{run_id} ({mode})" if mode else run_id))
    elif mode:
        details.append(("Mode", mode))
    if as_of := _text(manifest.get("as_of")).strip():
        details.append(("Evidence as of", _report_date(as_of)))
    elif created := _text(manifest.get("created_utc")).strip():
        details.append(("Run created", _report_date(created)))
        if resumed := _text(manifest.get("resumed_utc")).strip():
            details.append(("Resumed", _report_date(resumed)))
    else:
        details.append(("Date", DATA_NOT_RECORDED))
    return tenant, details


def _handling_lines(profile: str | None, temporary_key: bool) -> list[tuple[str, str]]:
    if not profile:
        return []
    if profile == "local":
        return [("Handling", "local profile (unmasked)")]
    name = "customer pack" if profile == "customer_pack" else profile
    return [("Handling", f"{name} profile"), *_masking_reader_lines(temporary_key)]


def _first_reader_lines(selected_sections: Mapping[str, Any], format_name: str = "md",
                        findings_available: bool = True, sampled: Iterable[str] = (), unjudged: str = "",
                        states: Iterable[dict[str, Any]] = (), covers: RunScope | None = None) -> list[tuple[str, str]]:
    """The same result, limits and recovery steps in both human reports, before any priority actions."""
    if "summary" not in selected_sections and "manifest" not in selected_sections:
        return [("Result", f"{DATA_NOT_INCLUDED}. This selection omits run status, scope and coverage.")]

    summary = _mapping(selected_sections.get("summary"))
    manifest = _mapping(selected_sections.get("manifest"))
    surfaces = _first_reader_coverage_rows(selected_sections, "surface_coverage")
    unavailable = _first_reader_unavailable(selected_sections, states)
    status = _text(summary.get("overall_status") or manifest.get("overall_status")).strip()
    not_complete = [row for row in surfaces if _text(row.get("status")) != "complete"]
    complete = status == "ok" and bool(surfaces) and not unavailable and not not_complete
    sampled = list(sampled)
    # An excluded or unreadable source is not a measured zero.
    total = _findings_count(selected_sections, findings_available)
    summary_only = total is not None and "findings" in selected_sections and not findings_available
    no_findings = total == 0 and not summary_only
    source = "unavailable" if "findings" in selected_sections else "outside this report"
    probe = covers is not None and covers.probe
    if probe:
        result = PROBE_RESULT
        if not complete:
            result += " Some reads were blocked or skipped."
    elif not complete:
        if not status:
            result = "unknown. The run status is missing. Treat these results as incomplete."
        elif status == "ok" and not surfaces and not unavailable:
            result = "unknown. The run did not record coverage by surface. Treat these results as incomplete."
        else:
            result = "incomplete. Checks with too little evidence were left unassessed."
        if no_findings:
            result += " No findings were recorded. The unchecked areas remain unknown."
        elif total is None and "findings" in selected_sections:
            result += " The findings source is unavailable."
    elif sampled or unjudged:
        result = ("all planned reads finished. Records beyond the sample limits were not read." if sampled else
                  "all planned reads finished, but some policies were not judged.")
        if total is None:
            result += f" The findings source is {source}."
        elif no_findings:
            result += " No findings were recorded within these limits."
    else:
        if covers is not None and covers.left_out:
            state = "complete for the selected collectors"
            read = f"{covers.ran} of {covers.total} collectors ran."
        elif covers is not None and not covers.selected:
            state = "complete for what was read"
            read = "The bundle does not record which collectors ran. Each listed surface was read in full."
        else:
            state = "complete"
            read = "Every surface was read in full."
        if total is None:
            result = f"{state}, findings unknown. {read} The findings source is {source}."
        elif no_findings:
            result = f"{state}, no findings. {read}"
            if covers is not None and (covers.left_out or not covers.selected):
                result += " There is no clear result for the rest of the tenant."
        else:
            result = f"{state}. {read}"
    if summary_only and not probe:
        result += " The findings source is unavailable. The count comes from the summary."
    if unjudged and not probe:
        result += f" {unjudged}"
    lines = [("Result", result)]
    for collector, detail in unavailable[:_FIRST_READER_SOURCE_LIMIT]:
        lines.append(("Unavailable source", f"{collector} ({detail})" if detail else collector))
    lines.extend(("Sampled list", text) for text in sampled[:_FIRST_READER_SOURCE_LIMIT])
    if len(sampled) > _FIRST_READER_SOURCE_LIMIT:
        lines.append(("Sampled list", f"{len(sampled) - _FIRST_READER_SOURCE_LIMIT} more. "
                                      f"See all {len(sampled)} in normalized/bounded_samples.json."))
    if len(unavailable) > _FIRST_READER_SOURCE_LIMIT:
        rest = f"{len(unavailable) - _FIRST_READER_SOURCE_LIMIT} more, {len(unavailable)} unavailable in all."
        lines.append(("Unavailable source", rest))
    if unavailable:
        sources = [collector for collector, _ in unavailable[:_FIRST_READER_SOURCE_LIMIT]]
        if len(unavailable) > _FIRST_READER_SOURCE_LIMIT:
            sources.append("the other unavailable sources")
        names = ", ".join(sources[:-1]) + " and " + sources[-1] if len(sources) > 1 else sources[0]
        action = f"Check {names} before you rerun the {'probe' if probe else 'audit'}."
        if format_name == "md" and (where := _first_reader_reason_section(selected_sections, format_name)):
            action += f" See {'Coverage Gaps' if where == 'summary' else 'Blockers'} for details."
        lines.append(("Next action", action))

    if surfaces:
        coverage = f"{len(surfaces) - len(not_complete)} of {len(surfaces)} surfaces complete"
        if not_complete:
            coverage += ". Incomplete: " + ", ".join(
                f"{_text(row.get('surface'), 'unknown')} ({_text(row.get('status'), 'unknown')})" for row in not_complete
            )
    else:
        coverage = DATA_NOT_RECORDED
    # HTML already has the complete count in the figures. Name partial surfaces beside the result.
    if format_name != "html" or not_complete:
        lines.append(("Coverage", coverage))
    # In HTML the count stays visible and the reader can expand the names.
    if format_name != "html" and covers is not None and covers.left_out:
        lines.append((f"Not selected ({len(covers.left_out)})", covers.names_left_out))
    return lines


def _detection_heading(detection: Mapping[str, Any]) -> str:
    """The detection score with its denominator: the share enabled among the signals that could be verified."""
    signals = _dict_rows(detection.get("signals"))
    counts = {key: sum(1 for row in signals if row.get("status") == key) for key in ("on", "off")}
    counts["unknown"] = len(signals) - counts["on"] - counts["off"]
    score = detection.get("score")
    described = describe_signal_counts(counts["on"], counts["off"], counts["unknown"])
    return f"score {_text(score)}: {described}" if isinstance(score, (int, float)) and signals else (
        f"no score; {described}" if signals else f"score {_text(score, 'n/a')}")


def _proof_rows_headline(rows: list[dict[str, Any]]) -> str:
    """Reference rows by status, run-wide; a row is a citation of evidence, not a finding."""
    tally: dict[str, int] = {}
    for row in rows:
        status = _text(row.get("proof_status"), "unsupported") or "unsupported"
        tally[status] = tally.get(status, 0) + 1
    if not rows:
        return "Proof reference rows: none recorded (this is not a count of findings)."
    parts = ", ".join(f"{_markdown_cell(status)} {count}" for status, count in sorted(tally.items()))
    return f"Proof reference rows, all rules ({len(rows)}; rows are not findings): {parts}."


def _integrity_warning(integrity: Mapping[str, Any]) -> str:
    """What a report of a run that changed after it was finalized says first ("" for any other run)."""
    if not integrity_failed(integrity):
        return ""
    return (f"The run folder behind this report fails its integrity check: {_text(integrity.get('summary'))} "
            "Do not rely on this report before the cause is known.")


# Raw reference sections the HTML (and so the printed) report names rather than prints: the run bundle and the
# explorer carry them in full. The Markdown report names the last two in the same way. Of the baseline alignment it prints the counts and what was not assessed. Paths are relative to the bundle, never absolute.
_BUNDLE_REFERENCES = {
    "attack_paths": ("Attack Paths", "Report pack sections used in this preview.", "attack_paths"),
    "baseline_alignment": ("Baseline Alignment", "Report pack sections used in this preview.", "baseline_alignment"),
    "api_inventory": ("API Calls", "API inventory used in this preview.", ""),
    "normalized": ("Normalized Evidence", "Normalized evidence section used in this preview.", ""),
    "manifest": ("Manifest", "Run identity and artifact pointers for this preview.", ""),
}


def _bundle_reference_paths(key: str, citations: Iterable[Mapping[str, Any]]) -> list[Any]:
    reason = _BUNDLE_REFERENCES[key][1]
    return [row.get("artifact_path") for row in citations if row.get("reason") == reason and row.get("artifact_path")]


# Review R125: how SARIF shows a finding the run did not leave open. An accepted risk is a suppressed result (Code
# Scanning shows it as dismissed); a closed or resolved one is left out (the alert closes as fixed). A waiver that has
# expired accepts nothing, so its finding stays an open result.
_CLOSED_STATUSES = frozenset({"closed", "resolved"})


def _export_disposition(finding: Mapping[str, Any]) -> str:
    """``accepted``, ``closed`` or ``open``, as the gate counts it (``auditex.gate._status_class``): an accepted or
    closed status counts only with a matching, unexpired waiver behind it; anything else stays open."""
    status = _text(finding.get("status")).strip().lower()
    claimed = "accepted" if is_accepted_status(status) else "closed" if status in _CLOSED_STATUSES else "open"
    if claimed != "open" and (not has_matching_waiver(finding) or has_expired_waiver(finding)):
        return "open"
    return claimed


def _status_text(finding: Mapping[str, Any], disposition: str) -> str:
    """The recorded status as a report shows it: an accepted or closed one with the date its waiver ends or ended, or
    with the fact that no waiver matches, so a lapsed acceptance never reads as one that stands."""
    status = _text(finding.get("status"))
    if not is_accepted_status(status) and status.strip().lower() not in _CLOSED_STATUSES:
        return status
    expiry = waiver_expiry(finding)
    if disposition == "open":
        return f"{status} (waiver expired {expiry})" if has_expired_waiver(finding) else f"{status} (no matching waiver)"
    return f"{status} (waiver expires {expiry})" if expiry else status


def _disposition_at(finding: Mapping[str, Any], position: int, dispositions: list[str] | None) -> str:
    """The disposition worked out before redaction (``dispositions``, aligned with the findings) or, without one,
    from the row itself. Masking can make two ids equal, so a shareable export never matches waivers on its own
    redacted rows."""
    if dispositions is not None and position < len(dispositions):
        return dispositions[position]
    return _export_disposition(finding)
