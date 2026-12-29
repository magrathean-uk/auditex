"""What a report says before its sections: the first-reader lines, the proof and coverage headlines and how a finding counts today."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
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
        "How complete and well supported this run's evidence is, from 0 to 100. A high score does not mean that the "
        "tenant is secure: the risk score and the findings say that."
    ),
    "Control Simulator": (
        "current_risk_score adds up fixed points for every open finding and has no upper limit, so it cannot be compared "
        "with the risk score, which runs from 0 to 100. In both, higher is worse."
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
            add(collector, f"{surface}: {classes}" if surface and classes else surface or classes)
    for blocker in _dict_rows(selected_sections.get("blockers")):
        add(blocker.get("collector"), _text(blocker.get("error_class")) if blocker.get("error_class") != "unknown" else "")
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
    return "summary.json (coverage per surface)"


_FIRST_READER_ACTION_LIMIT = 3


def _first_reader_actions(selected_sections: Mapping[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """The supplied priority actions, in the order they were supplied, and the section that lists them in full.

    Next Actions is the run's own short priority list; the Action Plan is used only when Next Actions is not part of
    this report. Nothing is ranked or invented here.
    """
    for key, title in (("next_actions", "Next Actions"), ("action_plan", "Action Plan")):
        rows = _dict_rows(selected_sections.get(key))
        if rows:
            return rows, title
    return [], ""


def _first_reader_priority_lines(selected_sections: Mapping[str, Any]) -> list[tuple[str, str]]:
    rows, where = _first_reader_actions(selected_sections)
    lines = []
    for number, row in enumerate(rows[:_FIRST_READER_ACTION_LIMIT], start=1):
        label = _text(row.get("title")).strip() or _text(row.get("remediation")).strip() or "untitled action"
        detail = ", ".join(part for part in (_text(row.get("severity")).strip(), _text(row.get("id")).strip()) if part)
        lines.append(("Priority action", f"{number}. {label}" + (f" ({detail})" if detail else "")))
    if len(rows) > _FIRST_READER_ACTION_LIMIT:
        lines.append(("Priority action", f"{len(rows) - _FIRST_READER_ACTION_LIMIT} more in {where} below"))
    return lines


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
) -> tuple[str, str]:
    """The opening evidence pointer, and what it is evidence for.

    A pointer is tied to the first priority action only when a proof row names that action's finding, and that
    finding is the only one with the id; any other pointer is labelled general coverage evidence, so a reader is
    never led to think an unrelated record proves the action.
    """
    finding_id, candidates = _priority_proof_rows(selected_sections)
    supporting = [(_text(row.get("artifact_path")).strip(), _text(row.get("record_key")).strip())
                  for index, row in candidates if resolved_priority_rows is None or index in resolved_priority_rows]
    if supporting:
        artifact, record = min(supporting)
        pointer = f"{artifact}, record {record}" if record else artifact
        return "Evidence", f"supports priority action 1 ({finding_id.strip()}): {pointer}"
    pointer = _first_reader_evidence(selected_sections)
    actions, _ = _first_reader_actions(selected_sections)
    if actions:
        return "Evidence", f"general coverage evidence, not tied to priority action 1: {pointer}"
    return "Evidence", f"general coverage evidence: {pointer}"


def _first_reader_reason_section(selected_sections: Mapping[str, Any], format_name: str) -> str:
    """The section of this report, in this format, that gives the reason for each unavailable source ("" if none)."""
    summary = _mapping(selected_sections.get("summary"))
    if _dict_rows(summary.get("coverage_gaps")):
        return "Coverage Gaps" if format_name == "md" else "Summary (coverage_gaps)"
    if "blockers" in selected_sections and _dict_rows(selected_sections.get("blockers")):
        return "Blockers"
    if format_name == "html" and _dict_rows(_mapping(selected_sections.get("manifest")).get("coverage_gaps")):
        return "Manifest (coverage_gaps)"
    return ""


_MASKING_READER_LINE = (
    "a masked value is a real value replaced by a stable label for sharing; a run-local placeholder (such as "
    "<redacted-text> or <run-dir>) stands for text or a path withheld from this copy; absent evidence is shown as "
    "not recorded or unavailable and is never a masked value or a zero."
)
_TEMPORARY_KEY_READER_LINE = (
    "Pseudonym key: the labels in this document come from a temporary key and are not stable across sessions; do not "
    "match them against another export until `auditex report prepare-key RUN_DIR` has been run (full notice at the end)."
)


def _masking_reader_lines(temporary_key: bool) -> list[tuple[str, str]]:
    """What a shareable reader needs before the first register: the temporary-key warning, then the three kinds of gap."""
    return [*([("Pseudonym key", _TEMPORARY_KEY_READER_LINE.removeprefix("Pseudonym key: "))] if temporary_key else []),
            ("Reading masked values", _MASKING_READER_LINE)]


def _first_reader_lines(selected_sections: Mapping[str, Any], format_name: str = "md",
                        findings_available: bool = True, profile: str | None = None,
                        temporary_key: bool = False, sampled: Iterable[str] = (), unjudged: str = "",
                        states: Iterable[dict[str, Any]] = (),
                        covers: RunScope | None = None,
                        resolved_priority_rows: frozenset[int] | None = None) -> list[tuple[str, str]]:
    """The first-reader summary as (label, text) pairs, the same wording in every presentation format (W13).

    Status, scope, date, coverage and one evidence pointer come before any action text; a partial run names each
    unavailable source by its exact collector id and the next action. The states follow the evidence-eligibility
    contract: anything but a recorded, complete run is incomplete, and an empty result is clear only from complete
    reads. ``covers`` is what the run set out to read (``collector_scope.run_scope``): a run that left collectors out is
    complete for the ones it selected and says nothing about the rest of the tenant, and a probe judges nothing.
    """
    summary = _mapping(selected_sections.get("summary"))
    manifest = _mapping(selected_sections.get("manifest"))
    surfaces = _first_reader_coverage_rows(selected_sections, "surface_coverage")
    unavailable = _first_reader_unavailable(selected_sections, states)
    status = _text(summary.get("overall_status") or manifest.get("overall_status")).strip()
    not_complete = [row for row in surfaces if _text(row.get("status")) != "complete"]
    complete = status == "ok" and bool(surfaces) and not unavailable and not not_complete
    sampled = list(sampled)
    if "summary" not in selected_sections and "manifest" not in selected_sections:
        # Neither run-level section is selected (for example an action-plan-only report): there is no run status,
        # scope or coverage to state, and none is assumed.
        return [*([("Handling", f"{profile} profile"), *(_masking_reader_lines(temporary_key) if profile != "local" else [])]
                  if profile else []),
                ("Result", f"{DATA_NOT_INCLUDED}. The run status, scope and coverage sections are not part of this "
                           "selection, so this report makes no statement about them."),
                _first_reader_evidence_line(selected_sections)]
    # Only a recorded count or an included, readable findings source can show an empty result; an excluded or
    # unavailable one proves nothing.
    findings_total = _findings_count(selected_sections, findings_available)
    no_findings = findings_total == 0
    findings_unknown = findings_total is None

    if not status:
        result = ("unknown. The run status is not recorded, so treat every result below as incomplete; no rule is "
                  "shown as a pass on that basis.")
        if findings_unknown and "findings" in selected_sections:
            result += " The findings source is unavailable, so no finding count is known."
    elif status == "ok" and not surfaces and not unavailable:
        result = ("unknown. Coverage per surface is not recorded in this bundle, so treat every result below as "
                  "incomplete; no rule is shown as a pass on that basis.")
        if no_findings:
            result += " No findings from what was read is not a clear result."
        elif findings_unknown and "findings" in selected_sections:
            result += " The findings source is unavailable, so no finding count is known."
    elif complete and (sampled or unjudged):
        result = ("all planned reads finished, but some lists were read only up to a row limit. They are named below, and "
                  "records past the limit were not read." if sampled else
                  "all planned reads finished, but some policies were not judged.")
        if findings_unknown:
            result += (" The findings source is "
                       f"{'unavailable' if 'findings' in selected_sections else 'not part of this report'}, so no finding "
                       "count is known.")
        elif no_findings:
            result += (" No rule raised a finding from what was read; for the "
                       f"{'sampled lists' if sampled else 'policies that were not judged'} this is not a clear result.")
        else:
            result += f" The findings below do not cover those {'records' if sampled else 'policies'}."
    elif complete and covers is not None and (covers.left_out or not covers.selected):
        if covers.selected:
            state = "complete for the selected collectors"
            read = f"{covers.ran} of {covers.total} collectors ran, and every surface they cover was read in full"
        else:
            state = "complete for what was read"
            read = "This bundle does not record which collectors the run selected; every surface it names was read in full"
        if findings_unknown:
            result = (f"{state}, findings unknown. {read}, but the findings source is "
                      f"{'unavailable' if 'findings' in selected_sections else 'not part of this report'} and no finding "
                      "count is recorded, so this report does not conclude that there are no findings.")
        elif no_findings:
            result = (f"{state}, no findings. {read}. No rule raised a finding within this scope and date. This is no clear "
                      "result for the rest of the tenant.")
        else:
            result = f"{state}. {read}; the findings below come from complete data and do not cover the rest of the tenant."
    elif complete and findings_unknown:
        result = ("complete, findings unknown. Every surface was read in full, but the findings source is "
                  f"{'unavailable' if 'findings' in selected_sections else 'not part of this report'} and no finding "
                  "count is recorded, so this report does not conclude that there are no findings.")
    elif complete and no_findings:
        result = ("complete, no findings. Every surface was read in full and no rule raised a finding within this "
                  "scope and date; an empty result from complete reads, not a skipped check.")
    elif complete:
        result = "complete. Every surface was read in full; the findings below come from complete data."
    else:
        result = ("incomplete. Some reads were blocked or skipped; every rule that could not be judged from complete "
                  "data is reported as not_assessed, never as a pass.")
        if no_findings:
            result += " No findings from what was read is not a clear result."
        elif findings_unknown and "findings" in selected_sections:
            result += " The findings source is unavailable, so no finding count is known."
    if covers is not None and covers.probe:
        result = PROBE_RESULT + ("" if complete else " Some reads were blocked or skipped; they are named below.")
    elif unjudged:
        result += f" {unjudged}"
    # No provider is assumed: a bundle without provider metadata names the tenant alone.
    platform = _text(manifest.get("platform") or summary.get("platform")
                     or _mapping(summary.get("provider_scorecard")).get("platform")).strip()
    tenant = _text(summary.get('tenant_name') or manifest.get('tenant_name'), 'unknown')
    scope = f"{_provider_label(platform)} tenant {tenant}" if platform else f"Tenant {tenant} (provider not recorded)"
    run_id = _text(summary.get("run_id") or manifest.get("run_id")).strip()
    if run_id:
        scope += f", run {run_id}"
    mode = _text(manifest.get("mode")).strip()
    if mode:
        scope += f" ({mode})"
    lines = [("Scope", scope)]

    if _text(manifest.get("as_of")).strip():
        date = f"{_text(manifest.get('as_of')).strip()} (evidence as of)"
    elif _text(manifest.get("created_utc")).strip():
        date = f"{_text(manifest.get('created_utc')).strip()} (run created)"
        if resumed := _text(manifest.get("resumed_utc")).strip():
            date += f", resumed {resumed}"
    else:
        date = "not recorded in this bundle"
    lines.append(("Date", date))
    if profile:
        lines.append(("Handling", f"{profile} profile"))
        if profile != "local":
            lines.extend(_masking_reader_lines(temporary_key))
    lines.append(("Result", result))
    if covers is not None and covers.left_out:
        count = len(covers.left_out)
        lines.append(("Not selected", f"{count} collector{'' if count == 1 else 's'}, so nothing here covers them: "
                                      f"{covers.names_left_out}"))

    # The limitation comes straight after the outcome: each unavailable source by its exact id, the full count, and
    # the one action that recovers it, before coverage detail or any optional narrative.
    for collector, detail in unavailable[:_FIRST_READER_SOURCE_LIMIT]:
        lines.append(("Unavailable source", f"{collector} ({detail})" if detail else collector))
    lines.extend(("Sampled list", text) for text in sampled[:_FIRST_READER_SOURCE_LIMIT])
    if len(sampled) > _FIRST_READER_SOURCE_LIMIT:
        lines.append(("Sampled list", f"{len(sampled) - _FIRST_READER_SOURCE_LIMIT} more, {len(sampled)} sampled in all; "
                                      "all are listed in normalized/bounded_samples.json of the run"))
    where = _first_reader_reason_section(selected_sections, format_name) if unavailable else ""
    if len(unavailable) > _FIRST_READER_SOURCE_LIMIT:
        rest = f"{len(unavailable) - _FIRST_READER_SOURCE_LIMIT} more, {len(unavailable)} unavailable in all"
        lines.append(("Unavailable source", rest + (f"; all are listed in {where} below" if where else "; all are listed below")))
    if unavailable:
        names = ", ".join(collector for collector, _ in unavailable[:_FIRST_READER_SOURCE_LIMIT])
        action = (f"restore the read for {names} and run the probe again." if covers is not None and covers.probe else
                  f"restore the read for {names} and run the audit again; until then every rule that depends on it "
                  "stays not_assessed.")
        if where:
            action += f" {where} below gives the reason for each."
        lines.append(("Next action", action))

    if surfaces:
        coverage = f"{len(surfaces) - len(not_complete)} of {len(surfaces)} surfaces complete"
        if not_complete:
            coverage += "; not complete: " + ", ".join(
                f"{_text(row.get('surface'), 'unknown')} ({_text(row.get('status'), 'unknown')})" for row in not_complete
            )
    else:
        coverage = "not recorded in this bundle"
    lines.append(("Coverage", coverage))

    # Priority actions exist only when the run supplied them; a complete run with none keeps no action region and
    # states its evidence basis instead.
    priority = _first_reader_priority_lines(selected_sections)
    lines.extend(priority)
    label, text = _first_reader_evidence_line(selected_sections, resolved_priority_rows)
    if priority or unavailable or not complete:
        lines.append((label, text))
    else:
        lines.append(("Evidence basis", text.removeprefix("general coverage evidence: ") + "; general coverage evidence"))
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
