"""The HTML report."""
from __future__ import annotations

import html
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .collector_scope import RunScope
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
    _disposition_at,
    _executive_rows,
    _findings_count,
    _first_reader_coverage_rows,
    _first_reader_evidence_line,
    _first_reader_lines,
    _first_reader_reason_section,
    _first_reader_unavailable,
    _framework_rows,
    _handling_lines,
    _not_assessed_rows,
    _ordered_findings,
    _priorities,
    _run_details,
    _severity_breakdown,
    _shown_data,
    _status_text,
)
from .report_text import (
    _HTML_STYLE,
    REPORT_DISCLAIMER,
    _dict_rows,
    _display_data,
    _html,
    _html_lines,
    _json,
    _mapping,
    _plural_word,
    _text,
    display_text,
)

# The ruled register (W17): reader sections are registers of whole values, never raw JSON blocks. A status is a
# word in its tone, an identifier is shown whole and selects as one piece, a missing value is named, never zeroed.
_STATUS_KEYS = frozenset({"status", "proof_status", "verdict", "result", "overall_status", "trust_level"})
_SEVERITY_KEYS = frozenset({"severity", "risk_rating"})
_ID_KEYS = frozenset({"id", "key", "record_key", "collector", "artifact_path", "json_pointer", "policy_id",
                      "control_id", "check_id", "finding_id"})
_TIME_KEYS = frozenset({"as_of", "timestamp"})
_ISO_DATE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?")
_WEB_ADDRESS = re.compile(r"https?://[^\s<>\"'`]+")
_STATUS_TONES = {
    **dict.fromkeys(("met", "pass", "passed", "ok", "complete", "completed", "resolved", "verified", "clean", "fixed",
                     "compliant", "covered", "valid", "supported"), "success"),
    **dict.fromkeys(("open", "fail", "failed", "not_met", "critical", "error", "blocked", "invalid", "denied",
                     "missing", "unresolved", "not_covered"), "danger"),
    **dict.fromkeys(("partial", "not_assessed", "warning", "unknown", "skipped", "stale", "incomplete", "degraded",
                     "unverified", "pending"), "warning"),
    **dict.fromkeys(("running", "in_progress", "planned"), "info"),
}
_SEVERITY_TONES = {"critical": "danger", "high": "warning", "medium": "info"}


def _status_word(value: Any, *, severity: bool = False) -> str:
    word = display_text(value)
    tones = _SEVERITY_TONES if severity else _STATUS_TONES
    tone = tones.get(word.strip().lower().replace(" ", "_"), "neutral")
    return f'<span class="status status-{tone}">{_html(word)}</span>'


def _id_html(value: Any) -> str:
    return f'<code class="id">{_html(value)}</code>'


def _time_html(value: Any) -> str:
    return f'<time datetime="{_html(value)}">{_html(value)}</time>'


def _unavailable(text: str) -> str:
    return f'<span class="unavailable">{_html(text)}</span>'


def _is_time_key(key: str) -> bool:
    return key in _TIME_KEYS or key.endswith(("_at", "_utc"))


def _is_id_key(key: str) -> bool:
    return key in _ID_KEYS or key.endswith(("_id", "_ids", "_key", "_path"))


def _scalar_html(key: str, value: Any) -> str:
    if value is None or value == "":
        return _unavailable("Not recorded")
    if isinstance(value, bool):
        return _html(str(value).lower())
    if isinstance(value, str):
        if key in _STATUS_KEYS:
            return _status_word(value)
        if key in _SEVERITY_KEYS:
            return _status_word(value, severity=True)
        if _is_time_key(key) and _ISO_DATE.fullmatch(value):
            return _time_html(value)
        # Only a plain web address whose text shows exactly where it goes becomes a link; the destination is the
        # visible text, so print and copy keep it.
        if _WEB_ADDRESS.fullmatch(value) and display_text(value) == value:
            return f'<a href="{_html(value)}">{_html(value)}</a>'
        if _is_id_key(key):
            return _id_html(value)
    return _html(value)


def _value_html(key: str, value: Any) -> str:
    """One register cell: a scalar as a word, ID or date; scalar lists in order; records as a nested register."""
    if isinstance(value, list) and value and all(isinstance(item, Mapping) for item in value):
        return _register_table(value)
    if isinstance(value, list) and all(not isinstance(item, (Mapping, list)) for item in value):
        return ", ".join(_scalar_html(key, item) for item in value) if value else _unavailable("None recorded")
    if isinstance(value, Mapping):
        return _facts_table(value) if value else _unavailable("None recorded")
    if isinstance(value, list):
        return f'<pre class="value">{html.escape(_json(_display_data(value)), quote=True)}</pre>'
    return _scalar_html(key, value)


def _register_table(rows: Iterable[Mapping[str, Any]], css_class: str = "register") -> str:
    """Records as a register. Records of different shapes are grouped by shape, one register each, so a column that
    only some records have is never a column of "Not recorded" labels for the others."""
    rows = [row for row in rows if isinstance(row, Mapping)]
    shapes: dict[tuple[str, ...], list[Mapping[str, Any]]] = {}
    for row in rows:
        shapes.setdefault(tuple(sorted(str(key) for key in row)), []).append(row)
    if len(shapes) > 1:
        return '<div class="register-groups">' + "".join(
            _register_table(group, css_class) for group in shapes.values()) + "</div>"
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    css_class = css_class + scroll
    columns: list[str] = []
    for row in rows:
        columns.extend(key for key in row if key not in columns)
    head = "".join(f'<th scope="col">{_html(column)}</th>' for column in columns)
    body = "".join(
        "<tr>" + "".join(f'<td data-label="{_html(column)}">{_value_html(column, row.get(column))}</td>' for column in columns) + "</tr>"
        for row in rows
    )
    return f'<table class="{css_class}" tabindex="0"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _render_register_section(title: str, payload: Any, anchor: str = "") -> str:
    """A reader section as a register: records as rows, a mapping as labelled facts, nothing as a named empty state."""
    if isinstance(payload, Mapping):
        return _render_key_values(title, payload, anchor)
    opening = f'<section id="{_html(anchor)}">' if anchor else "<section>"
    if isinstance(payload, list) and payload and all(isinstance(item, Mapping) for item in payload):
        # A blocker can have nine fields including a nested recommendation. Keep each record together
        # and give its message the width of a facts row, even when the reader cannot scroll sideways.
        if any(len(item) > 6 for item in payload):
            tables = "".join(_labelled_facts((key, key, value) for key, value in item.items()) for item in payload)
            return f'{opening}<h2>{_html(title)}</h2><div class="register-groups">{tables}</div></section>'
        return f"{opening}<h2>{_html(title)}</h2>{_register_table(payload)}</section>"
    if isinstance(payload, list) and payload:
        return f"{opening}<h2>{_html(title)}</h2><p>{_value_html('', payload)}</p></section>"
    return f'{opening}<h2>{_html(title)}</h2><p class="empty">Nothing recorded in this bundle.</p></section>'


def _facts_table(values: Mapping[str, Any], anchor: str = "") -> str:
    fields = ((str(key), str(key), values[key]) for key in sorted(values, key=str))
    return _labelled_facts(fields, anchor)


def _labelled_facts(fields: Iterable[tuple[str, str, Any]], anchor: str = "") -> str:
    rows = []
    for key, label, value in fields:
        marker = f' id="{anchor}-gaps"' if anchor in ("summary", "manifest") and key == "coverage_gaps" else ""
        rows.append(f'<tr{marker}><th scope="row">{_html(label)}</th><td>{_value_html(key, value)}</td></tr>')
    if not rows:
        return ""
    return f'<table class="register register-facts"><tbody>{"".join(rows)}</tbody></table>'


def _render_key_values(title: str, values: Mapping[str, Any], anchor: str = "") -> str:
    opening = f'<section id="{_html(anchor)}">' if anchor else "<section>"
    if not values:
        return f'{opening}<h2>{_html(title)}</h2><p class="empty">Nothing recorded in this bundle.</p></section>'
    if anchor == "executive-summary":
        facts, top = _executive_rows(values)
        findings = f"<h3>Top findings</h3>{_register_table(top)}" if top else ""
        return f"{opening}<h2>{_html(title)}</h2>{_labelled_facts(facts)}{findings}</section>"
    note = f"<p>{_html(_SCORE_NOTES[title])}</p>" if title in _SCORE_NOTES else ""
    return f"{opening}<h2>{_html(title)}</h2>{note}{_facts_table(values, anchor)}</section>"


def _cell_or_missing(value: Any, render: Callable[[Any], str]) -> str:
    return render(value) if value not in (None, "") else _unavailable("Not recorded")


def _link_map(sections: Mapping[str, Any]) -> dict[str, Any]:
    """Document-local anchors for the findings and proof groups of a report, resolved from the UNMASKED sections.

    Masking can make two finding labels equal, so the relationship between a finding and its proof rows is settled
    here, before masking, and carried as positions. An anchor is built from a position (``finding-3``), never from a
    value in the data, so no private value reaches an anchor. A proof row joins a finding only when the finding id
    names exactly one finding; an id that is missing or shared by two findings links nowhere.
    """
    findings = _dict_rows(sections.get("findings"))
    owners: dict[str, list[int]] = {}
    for position, row in enumerate(findings):
        finding_id = _text(row.get("id")).strip()
        if finding_id:
            owners.setdefault(finding_id, []).append(position)
    proof_owner: list[int | None] = []
    for row in _dict_rows(sections.get("proof_table")):
        finding_id = _text(row.get("finding_id") or row.get("id")).strip()
        positions = owners.get(finding_id, [])
        proof_owner.append(positions[0] if len(positions) == 1 else None)
    return {"findings": len(findings), "proof_owner": proof_owner}


def _proof_counts(links: Mapping[str, Any] | None) -> dict[int, int]:
    counts: dict[int, int] = {}
    for position in _mapping(links).get("proof_owner") or []:
        if position is not None:
            counts[position] = counts.get(position, 0) + 1
    return counts


def _finding_anchor(position: int) -> str:
    return f"finding-{position + 1}"


def _proof_anchor(position: int) -> str:
    return f"proof-{position + 1}"


def _finding_time(item: Mapping[str, Any]) -> str:
    for key in ("collected_at", "observed_at"):
        value = _text(item.get(key)).strip()
        if value:
            return value
    return ""


def _reference_rows(
    refs: list[tuple[str, str, Mapping[str, Any]]], fallback: str, columns: int,
) -> list[str]:
    """One subordinate row per evidence reference. Each observation shows its time once: the reference's own
    collection time, else the finding's, else the row says it is not recorded."""
    rows = []
    for artifact, record, ref in refs:
        source = _id_html(artifact) if artifact else _unavailable("Artifact not recorded")
        key = f' <span class="ref-key">record {_id_html(record)}</span>' if record.strip() else ""
        stamp = _text(ref.get("collected_at")).strip() or fallback
        observed = _time_html(stamp) if stamp else _unavailable("Time not recorded")
        rows.append(f'<tr class="ref-row"><td class="ref-source">{source}{key}</td>'
                    f'<td class="ref-time" colspan="{columns - 1}">Observed {observed}</td></tr>')
    if not rows:
        stamp = _time_html(fallback) if fallback else ""
        reason = _unavailable("No evidence reference recorded")
        rows.append(f'<tr class="ref-row"><td class="ref-source" colspan="{columns}">{reason}'
                    f'{f" Observed {stamp}" if stamp else ""}</td></tr>')
    return rows


def _render_findings_table(title: str, rows: Iterable[Mapping[str, Any]], anchor: str = "",
                           links: Mapping[str, Any] | None = None, dispositions: list[str] | None = None) -> str:
    """Findings as one block per finding, the most severe first and then by title: identity and title, severity,
    disposition and proof count on top, then the affected objects, impact and remediation, then one subordinate row per
    evidence reference carrying its source, key and time."""
    rows = list(rows)
    proof_rows = _proof_counts(links)
    body = []
    # Anchors and dispositions go by the position in the run, so each row keeps its own.
    for position, item in _ordered_findings(rows):
        evidence = item.get("evidence_refs")
        refs = []
        for ref in evidence if isinstance(evidence, list) else []:
            if isinstance(ref, Mapping):
                artifact = _text(ref.get("artifact_path")).strip()
                record = _text(ref.get("record_key"))
                if artifact or record.strip():
                    refs.append((artifact, record, ref))
        if position in proof_rows:
            # The Proof Table of this report has this finding's group: count its rows and link to them.
            proof = f'<a href="#{_proof_anchor(position)}">{_html(_plural_word(proof_rows[position], "proof row"))}</a>'
        elif evidence is None:
            proof = _unavailable("Not recorded")
        else:
            proof = _html(_plural_word(len(refs), "reference"))
        identity = [f'<p class="row-title">{_html(item.get("title"))}</p>'] if item.get("title") not in (None, "") else []
        ids = [_id_html(item.get(key)) for key in ("id", "rule_id") if item.get(key) not in (None, "")]
        if ids:
            identity.append(f'<p class="finding-ids">{" ".join(ids)}</p>')
        affected = _scope_html(item)
        text = [f"<div><strong>Affected:</strong> {affected}</div>"] if affected else []
        for label, key in (("Impact", "impact"), ("Remediation", "remediation")):
            if item.get(key) not in (None, ""):
                text.append(f"<p><strong>{label}:</strong> {_html(item.get(key))}</p>")
        marker = f' id="{_finding_anchor(position)}"' if links is not None else ""
        severity = _cell_or_missing(item.get("severity"), lambda v: _status_word(v, severity=True))
        status = _status_text(item, _disposition_at(item, position, dispositions))
        block = [
            f'<tr class="finding-row"{marker}>'
            f'<th scope="row">{"".join(identity) or _unavailable("Not recorded")}</th>'
            f'<td data-label="Severity">{severity}</td>'
            f'<td data-label="Disposition">{_cell_or_missing(status, _status_word)}</td>'
            f'<td class="num" data-label="Proof">{proof}</td></tr>'
        ]
        if text:
            block.append(f'<tr class="finding-text"><td colspan="4">{"".join(text)}</td></tr>')
        block.extend(_reference_rows(refs, _finding_time(item), 4))
        body.append(f'<tbody class="finding">{"".join(block)}</tbody>')
    opening = f'<section id="{anchor}">' if anchor else "<section>"
    if not body:
        return f'{opening}<h2>{_html(title)}</h2><p class="empty">No {_html(title.lower())} recorded in this bundle.</p></section>'
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (
        f'{opening}<h2>{_html(title)}</h2><table class="register register-findings{scroll}" tabindex="0"><thead><tr>'
        '<th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Disposition</th>'
        '<th scope="col">Proof</th></tr></thead>'
        f"{''.join(body)}</table></section>"
    )


_SCROLL_ROWS = 12


def _scope_html(item: Mapping[str, Any]) -> str:
    values = item.get("affected_objects") if item.get("affected_objects") not in (None, "", []) else item.get("scope")
    if values in (None, "", []):
        return ""
    items = values if isinstance(values, list) else [values]
    return '<ul class="refs">' + "".join(f"<li>{_id_html(value)}</li>" for value in items if value not in (None, "")) + "</ul>"


def _render_actions_table(title: str, rows: Iterable[Mapping[str, Any]], anchor: str = "") -> str:
    """Next Actions and the Action Plan: only the fields the actions supply become columns, so no column is a
    column of "Not recorded" labels, and the width goes to the action text, the scope and the references."""
    rows = list(rows)
    opening = f'<section id="{anchor}">' if anchor else "<section>"
    if not rows:
        return f'{opening}<h2>{_html(title)}</h2><p class="empty">No {_html(title.lower())} recorded in this bundle.</p></section>'

    def supplied(key: str) -> bool:
        return any(item.get(key) not in (None, "", [], {}) for item in rows)

    def action(item: Mapping[str, Any]) -> str:
        text = [f'<p class="row-title">{_html(item.get("title"))}</p>'] if item.get("title") not in (None, "") else []
        for label, key in (("Impact", "impact"), ("Remediation", "remediation")):
            if item.get(key) not in (None, ""):
                text.append(f"<p><strong>{label}:</strong> {_html(item.get(key))}</p>")
        return "".join(text) or _unavailable("Not recorded")

    columns: list[tuple[str, Callable[[Mapping[str, Any]], str]]] = [("Action", action)]
    if supplied("severity"):
        columns.append(("Severity", lambda item: _cell_or_missing(item.get("severity"), lambda v: _status_word(v, severity=True))))
    if supplied("status"):
        columns.append(("Status", lambda item: _cell_or_missing(item.get("status"), _status_word)))
    if any(_scope_html(item) for item in rows):
        columns.append(("Scope", lambda item: _scope_html(item) or _unavailable("Not recorded")))
    if supplied("id"):
        columns.append(("ID", lambda item: _cell_or_missing(item.get("id"), _id_html)))
    if supplied("rule_id"):
        columns.append(("Rule", lambda item: _cell_or_missing(item.get("rule_id"), _id_html)))
    if any(_dict_rows(item.get("evidence_refs")) for item in rows):
        def references(item: Mapping[str, Any]) -> str:
            fallback = _finding_time(item)
            parts = []
            for ref in _dict_rows(item.get("evidence_refs")):
                artifact, record = _text(ref.get("artifact_path")).strip(), _text(ref.get("record_key"))
                if not (artifact or record.strip()):
                    continue
                stamp = _text(ref.get("collected_at")).strip() or fallback
                parts.append("<li>" + (_id_html(artifact) if artifact else _unavailable("Artifact not recorded"))
                             + (f" record {_id_html(record)}" if record.strip() else "")
                             + (f" {_time_html(stamp)}" if stamp else "") + "</li>")
            return f'<ul class="refs">{"".join(parts)}</ul>' if parts else _unavailable("Not recorded")
        columns.append(("References", references))
    head = "".join(f'<th scope="col">{_html(label)}</th>' for label, _ in columns)
    body = []
    for number, item in enumerate(rows, 1):
        # The opening uses positions in this same list. A masked id may be shared by several actions.
        marker = f' id="{anchor}-{number}"' if anchor else ""
        cells = "".join(f'<td data-label="{label}">{render(item)}</td>' for label, render in columns)
        body.append(f"<tr{marker}>{cells}</tr>")
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (f'{opening}<h2>{_html(title)}</h2><table class="register register-actions{scroll}" tabindex="0"><thead><tr>{head}'
            f"</tr></thead><tbody>{''.join(body)}</tbody></table></section>")


def _render_proof_table(rows: Iterable[Mapping[str, Any]], links: Mapping[str, Any] | None = None) -> str:
    """Proof rows with the finding, source, key and the observation time (or the reason it did not resolve) once.
    The first row of each finding's group carries the group anchor the Findings register links to."""
    rows = list(rows)
    owners = list(_mapping(links).get("proof_owner") or [])
    if len(owners) != len(rows):
        owners = [None] * len(rows) if links is not None else []
    seen: set[int] = set()
    body = []
    for index, item in enumerate(rows):
        owner = owners[index] if owners else None
        marker, finding = "", _cell_or_missing(item.get("finding_id") or item.get("id"), _id_html)
        if owner is not None:
            if owner not in seen:
                seen.add(owner)
                marker = f' id="{_proof_anchor(owner)}"'
            finding = f'<a href="#{_finding_anchor(owner)}">{finding}</a>'
        rule = f'<p class="finding-ids">{_id_html(item.get("rule_id"))}</p>' if item.get("rule_id") not in (None, "") else ""
        source = "".join(f"<p>{_id_html(item.get(key))}</p>" for key in ("collector", "artifact_path") if item.get(key) not in (None, ""))
        keys = "".join(f"<p>{_id_html(item.get(key))}</p>" for key in ("record_key", "json_pointer") if item.get(key) not in (None, ""))
        reason = _text(item.get("unresolved_reason")).strip()
        stamp = _text(item.get("collected_at")).strip()
        observed = ""
        if stamp:
            observed += f"<p>{_time_html(stamp)}</p>"
        if reason:
            observed += f'<p class="unresolved-reason">{_html(reason)}</p>'
        body.append(
            f"<tr{marker}>"
            f'<th scope="row" id="reference-{index + 1}">{finding}{rule}</th>'
            f'<td data-label="Proof">{_cell_or_missing(item.get("proof_status"), _status_word)}</td>'
            f'<td data-label="Source">{source or _unavailable("Not recorded")}</td>'
            f'<td data-label="Key">{keys or _unavailable("Not recorded")}</td>'
            f'<td data-label="Observed or reason">{observed or _unavailable("Not recorded")}</td>'
            "</tr>"
        )
    if not body:
        return '<section id="proof-table"><h2>Proof Table</h2><p class="empty">No proof rows recorded in this bundle.</p></section>'
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (
        f'<section id="proof-table"><h2>Proof Table</h2><table class="register register-proof{scroll}" tabindex="0"><thead><tr>'
        '<th scope="col">Finding</th><th scope="col">Proof</th><th scope="col">Source</th>'
        '<th scope="col">Key</th><th scope="col">Observed or reason</th></tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table></section>"
    )


def _render_policy_explanations_html(rows: list[dict[str, Any]], heading: Any = None) -> str:
    title, note = _policy_explanations_heading(heading)
    parts = [f"<section><h2>{_html(title)}</h2>"]
    if _assessment_unusable(heading):
        parts.append(f'<p class="coverage-note">{_html(UNUSABLE_ASSESSMENT_NOTICE)}</p>')
    if note:
        parts.append(f'<p class="coverage-note">{_html(note)}</p>')
    left_out, left_out_note = _unexplained_policies(heading)
    if left_out:
        parts.append(f'<p class="coverage-note">{_html(left_out_note)}</p><ul>'
                     + "".join(f"<li>{_html(_unexplained_policy_text(row))}</li>" for row in left_out) + "</ul>")
    for row in rows:
        explainer = row["explainer"]
        verdict = row["verdict"].replace("_", " ").capitalize()
        parts.append(f"<h3>{_html(row['policy_id'])} - {_html(verdict)}</h3>")
        parts.append(f"<h4>What this means</h4><p>{_html(explainer['explanation'])}</p><h4>What to do</h4>")
        steps = explainer["remediation_steps"]
        parts.append("<ol>" + "".join(f"<li>{_html_lines(step)}</li>" for step in steps) + "</ol>"
                     if steps else "<p>No actions recorded.</p>")
    return "".join(parts) + "</section>"


def _figure(label: str, metric: Any = None, unit: str = "", note: str = "", *, included: bool = True) -> str:
    """One labelled figure: the metric and its unit apart, or the value named Unavailable, never zero."""
    if metric is None:
        value = ('<dd class="figure-value figure-unavailable">Unavailable</dd>'
                 f'<dd class="figure-note">{_html(_shown_data(None, included=included).capitalize())}</dd>')
    else:
        unit_html = f' <span class="figure-unit">{_html(unit)}</span>' if unit else ""
        value = f'<dd class="figure-value"><span class="figure-metric">{_html(metric)}</span>{unit_html}</dd>'
        if note:
            value += f'<dd class="figure-note">{_html(note)}</dd>'
    return f'<div class="figure"><dt class="figure-label">{_html(label)}</dt>{value}</div>'


def _render_figures(selected_sections: Mapping[str, Any], *, findings_available: bool = True,
                    states: Iterable[dict[str, Any]] = ()) -> str:
    """Four figures read from the same sources as the first-reader summary, so the two never disagree."""
    if "summary" not in selected_sections and "manifest" not in selected_sections:
        return ""
    summary = _mapping(selected_sections.get("summary"))
    count = _findings_count(selected_sections, findings_available)
    surfaces = _first_reader_coverage_rows(selected_sections, "surface_coverage")
    unavailable = _first_reader_unavailable(selected_sections, states)
    complete = sum(1 for row in surfaces if _text(row.get("status")) == "complete")
    sources = len(unavailable) if unavailable or (surfaces and complete == len(surfaces)) else None
    risk = _mapping(summary.get("risk"))
    score = risk.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        score = None
    unit = "of 100" if score is not None and 0 <= score <= 100 else ""
    grade = _text(risk.get("grade")).strip()
    breakdown = _severity_breakdown(summary, count)
    return (
        '<dl class="figures" aria-label="Key figures">'
        + _figure("Findings", count, "recorded", breakdown, included="findings" in selected_sections or "summary" in selected_sections)
        + _figure("Surfaces complete", complete if surfaces else None, f"of {len(surfaces)}")
        + _figure("Unavailable sources", sources, "collector" if sources == 1 else "collectors")
        + _figure("Risk score", score, unit, f"{grade} · Higher is worse" if grade else "Higher is worse",
                  included="summary" in selected_sections)
        + "</dl>"
    )


def _report_heading(sections: Mapping[str, Any], profile: str | None, temporary_key: bool) -> str:
    tenant, details = _run_details(sections)
    if tenant:
        title = f'<p class="report-name">Auditex report</p><h1>{_html(tenant)}</h1>'
    else:
        title = "<h1>Auditex report</h1>"
        if details:
            details.insert(0, ("Tenant", "Not recorded"))
    facts = "".join(f"<span><strong>{label}:</strong> {_html(value)}</span>" for label, value in details)
    handling = "".join(f"<p><strong>{label}:</strong> {_html(value)}</p>"
                       for label, value in _handling_lines(profile, temporary_key))
    return (
        f'<div class="masthead"><div>{title}<div class="run-details">{facts}</div></div>'
        f'<div class="handling">{handling}<p class="report-disclaimer">{_html(REPORT_DISCLAIMER)}</p></div></div>'
    )


def _render_result(sections: Mapping[str, Any], opening: list[tuple[str, str]], scope: RunScope | None) -> str:
    lines = []
    for label, value in opening:
        link = ""
        if label == "Next action" and (source := _first_reader_reason_section(sections, "html")):
            if source == "blockers":
                link = ' <a href="#blockers">See blockers</a>'
            else:
                link = f' <a href="#{source}-gaps">See coverage gaps in {source.capitalize()}</a>'
        lines.append(f'<p><strong>{label}:</strong> {_html(value)}{link}</p>')
    if scope and scope.left_out and ("summary" in sections or "manifest" in sections):
        label = f"Not selected ({len(scope.left_out)} of {scope.total} collectors)"
        names = _html(scope.names_left_out)
        lines.append(f'<details class="selection"><summary>{label}</summary><p>{names}</p></details>'
                     f'<p class="selection-print"><strong>{label}</strong><br>{names}</p>')
    return "".join(lines)


def _render_priorities(sections: Mapping[str, Any], resolved_priority_rows: frozenset[int] | None) -> str:
    where, items, more = _priorities(sections)
    if not items and "summary" not in sections and "manifest" not in sections:
        return ""
    label, text, index = _first_reader_evidence_line(sections, resolved_priority_rows)
    if index is not None:
        label = f'<a href="#reference-{index + 1}">{label}</a>'
    evidence = f'<div class="evidence"><h2>{label}</h2><p>{_html(text)}</p></div>'
    if not items:
        return evidence
    anchor = where.lower().replace(" ", "-")
    rows = []
    for number, (title, severity) in enumerate(items, 1):
        tone = _status_word(severity, severity=True) if severity else ""
        rows.append(f'<li><a href="#{anchor}-{number}">{_html(title)}</a>{tone}</li>')
    remaining = f'<p>{more} more in {where.capitalize()}</p>' if more else ""
    return (f'<div class="priorities"><div><h2>Priorities</h2><ol>{"".join(rows)}</ol>{remaining}</div>'
            f'{evidence}</div>')


def _report_links(sections: Mapping[str, Any]) -> str:
    links = "".join(
        f'<a href="#{key.replace("_", "-")}">{label}</a>'
        for key, label in (("findings", "Findings"), ("proof_table", "Proof table"), ("next_actions", "Next actions"),
                           ("action_plan", "Action plan"), ("executive_summary", "Executive summary"))
        if key in sections
    )
    return f'<nav class="facts" aria-label="Report sections">{links}</nav>' if links else ""


def _render_bundle_reference(key: str, citations: Iterable[Mapping[str, Any]], shown: str = "") -> str:
    """Where the run holds a section in full, under what this report shows of it (``shown``, ready HTML)."""
    title, _, field = _BUNDLE_REFERENCES[key]
    paths = _bundle_reference_paths(key, citations)
    if not paths:
        detail = "No file recorded in this bundle."
    else:
        detail = "In the run bundle: " + ", ".join(_id_html(path) for path in paths)
        if field:
            detail += f' (<code class="id">{_html(field)}</code>)'
    return f'<section><h2>{_html(title)}</h2>{shown}<p class="bundle-ref">{detail}</p></section>'


def _render_html(selected_sections: dict[str, Any], *, policy_heading: Any = None,
                 findings_available: bool = True, citations: Iterable[Mapping[str, Any]] = (),
                 links: Mapping[str, Any] | None = None, profile: str | None = None,
                 temporary_key: bool = False, sampled: Iterable[str] = (), unjudged: str = "",
                 states: Iterable[dict[str, Any]] = (), dispositions: list[str] | None = None,
                 integrity_warning: str = "", scope: RunScope | None = None,
                 resolved_priority_rows: frozenset[int] | None = None) -> str:
    summary = _mapping(selected_sections.get("summary"))
    # Anchors come from relationships settled before masking; a renderer called on its own settles them here.
    links = _link_map(selected_sections) if links is None else links
    states = list(states)
    opening = _first_reader_lines(selected_sections, "html", findings_available, sampled, unjudged, states, scope)
    sections = [
        "<!doctype html>",
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Auditex Report</title>",
        _HTML_STYLE,
        "</head><body><header class=\"band\">",
        _report_heading(selected_sections, profile, temporary_key),
        '<section class="first-reader">',
        f'<p class="integrity"><strong>Integrity:</strong> {_html(integrity_warning)}</p>' if integrity_warning else "",
        _render_result(selected_sections, opening, scope),
        "</section>",
        _render_figures(selected_sections, findings_available=findings_available, states=states),
        _render_priorities(selected_sections, resolved_priority_rows),
        "</header>",
        _report_links(selected_sections),
        "<main>",
    ]

    local_answer = _mapping(selected_sections.get("local_answer"))
    if isinstance(local_answer.get("text"), str) and local_answer["text"]:
        sections.append(f"<section><h2>Local answer</h2><pre>{_html_lines(local_answer['text'])}</pre></section>")
    # The reader registers first, straight after the band; the reference sections (summary facts, appendices,
    # explanations, raw inventories) follow them.
    if "findings" in selected_sections:
        finding_rows = _dict_rows(selected_sections.get("findings"))
        sections.append(_render_findings_table("Findings", finding_rows, "findings",
                                               links if links.get("findings") == len(finding_rows) else None, dispositions)
                        if findings_available else
                        '<section id="findings"><h2>Findings</h2><p class="empty">Findings source unavailable: no findings '
                        "are shown and none are concluded.</p></section>")
    if "proof_table" in selected_sections:
        sections.append(_render_proof_table(_dict_rows(selected_sections.get("proof_table")), links))
    if "next_actions" in selected_sections:
        sections.append(_render_actions_table("Next Actions", _dict_rows(selected_sections.get("next_actions")), "next-actions"))
    if "action_plan" in selected_sections:
        sections.append(_render_actions_table("Action Plan", _dict_rows(selected_sections.get("action_plan")), "action-plan"))
    for key, title in (("limitations", "Limitations"), ("blockers", "Blockers")):
        if key in selected_sections:
            sections.append(_render_register_section(title, selected_sections.get(key), key))
    if "attack_paths" in selected_sections:
        sections.append(_render_bundle_reference("attack_paths", citations))
    if "summary" in selected_sections:
        sections.append(_render_key_values("Summary", summary, "summary"))
    for key, title in (
        ("executive_summary", "Executive Summary"),
        ("technical_appendix", "Technical Appendix"),
        ("citation_summary", "Citation Summary"),
        ("license_profile", "License Profile"),
        ("auditor_score", _AUDITOR_SCORE_TITLE),
        ("control_simulator", "Control Simulator"),
        ("report_qa", "Report QA"),
    ):
        if key in selected_sections:
            anchor = "executive-summary" if key == "executive_summary" else ""
            sections.append(_render_key_values(title, _mapping(selected_sections.get(key)), anchor))
    if "reviewer_index" in selected_sections:
        sections.append(_render_register_section("Reviewer Index", selected_sections.get("reviewer_index")))
    if "baseline_alignment" in selected_sections:
        alignment = _mapping(selected_sections.get("baseline_alignment"))
        framework_rows, not_assessed = _framework_rows(alignment), _not_assessed_rows(alignment)
        sections.append(_render_bundle_reference(
            "baseline_alignment", citations,
            (_register_table(framework_rows, "register register-baseline") if framework_rows else "")
            + (f'<h3>Controls not assessed</h3>{_register_table(not_assessed, "register register-baseline")}' if not_assessed else "")))
    if ("policy_explanations" in selected_sections or _unexplained_policies(policy_heading)[0]
            or _assessment_unusable(policy_heading)):
        sections.append(_render_policy_explanations_html(_dict_rows(selected_sections.get("policy_explanations")),
                                                         policy_heading))
    for key, title in (
        ("detection_coverage", "Detection Coverage"),
        ("breach_sweep", "Breach Sweep"),
        ("public_footprint", "Public Footprint"),
    ):
        if key in selected_sections:
            sections.append(_render_register_section(title, selected_sections.get(key)))
    for key in ("api_inventory", "normalized"):
        if key in selected_sections:
            sections.append(_render_bundle_reference(key, citations))
    if "replay_context" in selected_sections:
        sections.append(_render_key_values("Replay Context", _mapping(selected_sections.get("replay_context"))))
    if "manifest" in selected_sections:
        sections.append(_render_register_section("Manifest", selected_sections.get("manifest"), "manifest"))

    sections.append("</main></body></html>\n")
    return "".join(sections)
