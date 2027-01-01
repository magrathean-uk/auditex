"""The CE+ practice run and its Markdown and HTML pages."""
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.run_files import UnsafeRunFileError

from .report_html import _SCROLL_ROWS, _status_word
from .report_markdown import _append_rows_markdown
from .report_reader import _report_date
from .report_text import (
    _HTML_STYLE,
    _dict_rows,
    _html,
    _is_count,
    _mapping,
    _markdown_cell,
    _plural_word,
    _text,
)
from .run_bundle import RunBundle


def ce_plus_practice_run(run_dir: str | Path, as_of: Any = None) -> dict[str, Any]:
    """The CE+ practice run for one finished bundle (``auditex.ce_plus``); reads the run, contacts no tenant.

    A run without a readable ``run-manifest.json`` is refused (exit 2 through the guarded CLI). A bundle without a
    ``cyber_essentials`` section still gives a practice run, with every requirement ``evidence_unknown``.
    """
    from .ce_plus import build_practice_run, load_catalogue

    bundle = RunBundle(Path(run_dir))
    manifest = bundle.manifest()
    if not manifest:
        raise UnsafeRunFileError("manifest")
    _, report_pack_payload = bundle.report_pack()
    frameworks = _mapping(_mapping(_mapping(report_pack_payload).get("baseline_alignment")).get("frameworks"))
    _, coverage = bundle._artifact_json("coverage_path", "coverage.json", [])
    return build_practice_run(
        frameworks.get("cyber_essentials"),
        manifest,
        load_catalogue(),
        as_of=as_of,
        coverage_rows=coverage if isinstance(coverage, list) else None,
        collector_coverage=bundle.collector_coverage(),
    )


_CE_PLUS_PLATFORMS = {"m365": "Microsoft 365", "google_workspace": "Google Workspace"}
_CE_PLUS_FLAG_LINES = (
    ("missing", "Missing evidence"),
    ("stale", "Stale evidence"),
    ("truncated", "Truncated lists"),
    ("conflicting", "Conflicting evidence"),
)


def _ce_plus_words(value: Any) -> str:
    return _text(value, "").replace("_", " ")


def _ce_plus_age(run: Mapping[str, Any]) -> str:
    age = run.get("evidence_age_days")
    if not isinstance(age, int) or isinstance(age, bool):
        return "not established"
    return f"{age} day{'' if age == 1 else 's'} old on {_report_date(_text(run.get('as_of')))}"


def _ce_plus_truncated_text(lists: list[dict[str, Any]], flagged: list[dict[str, Any]]) -> str:
    """Every cut list of the run: those that feed a flagged requirement apart from those that feed none."""
    from azure_tenant_audit.baselines import rule_evidence_collectors

    feeding = {
        collector
        for row in flagged
        for rule in _dict_rows(_mapping(row.get("evidence_observed")).get("rule_states"))
        for collector in rule_evidence_collectors(_text(rule.get("rule_id")))
    }

    def named(rows: list[dict[str, Any]]) -> str:
        return ", ".join(f"{row.get('collector')}/{row.get('list')}" for row in rows)

    used = [row for row in lists if row.get("collector") in feeding]
    if flagged and not used:
        used = lists  # a flagged requirement rests on a cut list; which one is not known
    others = [row for row in lists if row not in used]
    parts = []
    if flagged:
        parts.append(_plural_word(len(flagged), "requirement") + (f" ({named(used)})" if used else ""))
    if others:
        parts.append(f"{_plural_word(len(others), 'list')} feeding no Cyber Essentials requirement ({named(others)})")
    return "; ".join(parts)


def _ce_plus_quality_lines(payload: Mapping[str, Any]) -> list[tuple[str, str]]:
    """(label, text) per evidence-quality line, each stated even when there is nothing to report."""
    quality = _mapping(payload.get("evidence_quality"))
    requirements = _dict_rows(payload.get("requirements"))
    lines = []
    for flag, label in _CE_PLUS_FLAG_LINES:
        flagged = [row for row in requirements if flag in (row.get("evidence_flags") or [])]
        if flag == "truncated" and _dict_rows(quality.get("truncated_lists")):
            lines.append((label, _ce_plus_truncated_text(_dict_rows(quality.get("truncated_lists")), flagged)))
            continue
        if not flagged:
            age = _mapping(payload.get("run")).get("evidence_age_days")
            if flag == "stale" and (not isinstance(age, int) or isinstance(age, bool)):
                # A pack written with no age reference date cannot say fresh: the age is undetermined, not "none".
                lines.append((label, "undetermined: no age reference date was given"))
            else:
                lines.append((label, "none"))
            continue
        detail = f"{len(flagged)} requirement{'' if len(flagged) == 1 else 's'}"
        if flag == "missing":
            reasons = sorted({str(reason) for row in flagged for reason in row.get("unknown_reasons") or []})
            detail += f" ({', '.join(reasons)})" if reasons else ""
        elif flag == "conflicting":
            ids = sorted({str(item.get("conflict_id")) for row in flagged for item in _dict_rows(row.get("conflicts"))})
            detail += f" ({', '.join(ids)})"
        elif flag == "stale":
            detail += f"; {_ce_plus_age(_mapping(payload.get('run')))}"
        lines.append((label, detail))
    lines.append(("Coverage data", _ce_plus_words(quality.get("coverage_data"))))
    incomplete = [str(item) for item in quality.get("incomplete_collectors") or []]
    lines.append(("Incomplete collectors", ", ".join(incomplete) or "none"))
    section_missing = any(
        "cyber_essentials_section_missing" in (row.get("unknown_reasons") or []) for row in requirements
    )
    if section_missing:
        version = "not established (no Cyber Essentials section)"
    elif "requirements_version_mismatch" in (quality.get("flags") or []):
        version = "differs from the catalogue"
    else:
        version = "matches"
    lines.append(("Requirements version in the bundle", version))
    dropped = quality.get("dropped_requirement_id_count")
    count = (str(dropped) if dropped else "none") if _is_count(dropped) else "not established"
    lines.append(("Bundle requirement ids the catalogue lacks (not shown)", count))
    return lines


def _ce_plus_tables(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The rows every CE+ renderer prints, in order, from the redacted payload only."""
    actions = [
        {
            "rank": row.get("rank"),
            "action": f"{_text(row.get('title'), '')} ({_text(row.get('action_id'), '')})",
            "effort": f"{_text(row.get('effort'), '')} ({row.get('effort_weight')})",
            "covers": ", ".join(
                f"{item.get('requirement_id')} {_ce_plus_words(item.get('evidence_state'))} +{item.get('weight')}"
                for item in _dict_rows(row.get("coverage"))
            ),
            "score": f"{row.get('coverage_gained')} * 4 // {row.get('effort_weight')} = {row.get('rank_score')}",
            "proof": row.get("proof_to_gather"),
        }
        for row in _dict_rows(payload.get("next_actions"))
    ]
    themes: dict[str, list[dict[str, Any]]] = {}
    for row in _dict_rows(payload.get("requirements")):
        observed = _mapping(row.get("evidence_observed"))
        finding_ids = [str(item) for item in observed.get("finding_ids") or []]
        finding_count = observed.get("open_finding_count")
        if finding_ids:
            findings = ", ".join(finding_ids)
            if _is_count(finding_count) and finding_count > len(finding_ids):
                findings += f" ({len(finding_ids)} of {finding_count} shown)"
        elif _is_count(finding_count):
            findings = f"{finding_count} (identifiers unavailable)" if finding_count else "none"
        else:
            findings = "not established"
        themes.setdefault(_text(row.get("theme"), "other"), []).append(
            {
                "requirement": f"{_text(row.get('title'), '')} ({_text(row.get('requirement_id'), '')})",
                "status": _ce_plus_words(row.get("requirement_status")),
                "state": _ce_plus_words(row.get("evidence_state")),
                "outcome": f"{_ce_plus_words(row.get('requirement_status'))}; evidence {_ce_plus_words(row.get('evidence_state'))}",
                "flags": ", ".join(str(flag) for flag in row.get("evidence_flags") or []) or "none",
                "rules": (
                    f"{observed.get('rules_evaluated')} of {observed.get('rules_mapped')} evaluated, "
                    f"{observed.get('rules_with_gap')} with a gap"
                ),
                "findings": findings,
                "proof": ", ".join(str(item) for item in row.get("proof_still_needed") or []) or "none",
                "limits": row.get("evidence_limits"),
            }
        )
    tests = [
        {
            "test": f"{row.get('number')}. {_text(row.get('title'), '')}",
            "prepares": row.get("auditex_prepares"),
            "witness": row.get("assessor_witnesses"),
            "evidence": ", ".join(
                f"{item.get('requirement_id')} {_ce_plus_words(item.get('evidence_state'))}"
                for item in _dict_rows(row.get("linked_evidence"))
            ),
            "actions": ", ".join(str(item) for item in row.get("prepare_action_ids") or []),
        }
        for row in _dict_rows(payload.get("assessor_tests"))
    ]
    return {"actions": actions, "themes": themes, "tests": tests}


_CE_PLUS_ACTION_COLUMNS = (
    ("Rank", "rank"), ("Action", "action"), ("Effort", "effort"), ("Covers", "covers"), ("Score", "score"),
    ("Proof to gather", "proof"),
)
_CE_PLUS_REQUIREMENT_FACTS = (
    ("Outcome", "outcome"), ("Proof still needed", "proof"), ("Flags", "flags"), ("Rules", "rules"),
    ("Findings", "findings"), ("Evidence limits", "limits"),
)
_CE_PLUS_TEST_COLUMNS = (
    ("Test", "test"), ("Auditex can prepare", "prepares"), ("Assessor must witness", "witness"),
    ("Linked evidence", "evidence"), ("Prepare actions", "actions"),
)


def _ce_plus_header(payload: Mapping[str, Any]) -> list[tuple[str, str]]:
    run = _mapping(payload.get("run"))
    platform = _text(run.get("platform"), "unknown")
    return [
        ("Evidence date", _report_date(_text(run.get("evidence_collected_utc"))) or "not established"),
        ("Evidence age", _ce_plus_age(run)),
        ("Platform", _CE_PLUS_PLATFORMS.get(platform, platform)),
        (
            "Catalogue",
            f"{_text(payload.get('catalogue_version'), '')} · requirements {_text(payload.get('requirements_version'), '')} · "
            f"CE+ test specification {_text(payload.get('test_specification_version'), '')}",
        ),
    ]


def render_ce_plus_markdown(payload: Mapping[str, Any]) -> str:
    tables = _ce_plus_tables(payload)
    source = _mapping(payload.get("source"))
    lines = ["# Auditex CE+ practice run", "", _markdown_cell(payload.get("disclaimer")), ""]
    lines.extend(f"- {label}: {_markdown_cell(text)}" for label, text in _ce_plus_header(payload))
    lines.extend(["", "## Evidence quality", ""])
    lines.extend(f"- {label}: {_markdown_cell(text)}" for label, text in _ce_plus_quality_lines(payload))
    _append_rows_markdown(lines, "Next proof to gather", tables["actions"], _CE_PLUS_ACTION_COLUMNS)
    lines.extend(["", "## Requirements"])
    for theme, rows in tables["themes"].items():
        lines.extend(["", f"### {_ce_plus_words(theme).capitalize()}"])
        for row in rows:
            # One group per requirement: the requirement, its outcome and the proof still needed stay together, and
            # the supporting facts follow as short labelled lines instead of an eight-column row.
            lines.extend(["", f"#### {_markdown_cell(row.get('requirement'))}", ""])
            lines.extend(f"- {label}: {_markdown_cell(row.get(field))}" for label, field in _CE_PLUS_REQUIREMENT_FACTS)
    _append_rows_markdown(lines, "CE+ assessor tests", tables["tests"], _CE_PLUS_TEST_COLUMNS)
    lines.extend(["", "## Ranking formula", "", _markdown_cell(payload.get("ranking_formula"))])
    lines.extend([
        "",
        "## Source",
        "",
        f"{_markdown_cell(source.get('document_title'))}, {_text(source.get('document_url'), '')}, "
        f"{_markdown_cell(source.get('licence'))}. The wording here is Auditex's own.",
    ])
    return "\n".join(lines) + "\n"


def _ce_plus_html_table(title: str, rows: list[dict[str, Any]], columns: tuple[tuple[str, str], ...], level: int = 2) -> str:
    head = "".join(f"<th scope=\"col\">{_html(label)}</th>" for label, _ in columns)
    body = "".join(
        "<tr>" + "".join(f'<td data-label="{_html(label)}">{_html(row.get(field))}</td>' for label, field in columns)
        + "</tr>" for row in rows
    ) or f'<tr><td colspan="{len(columns)}">No entries recorded.</td></tr>'
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    focus = ' tabindex="0"' if rows else ""
    return (f'<h{level}>{_html(title)}</h{level}><table class="register register-practice{scroll}"{focus}><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table>")


def _ce_plus_requirements_html(title: str, rows: list[dict[str, Any]], level: int = 3) -> str:
    """Requirements with the requirement, its outcome and the proof still needed together on one line; flags, rules,
    findings and evidence limits sit beneath as labelled facts."""
    blocks = []
    for row in rows:
        facts = "".join(
            f"<p><strong>{_html(label)}:</strong> {_html(row.get(field))}</p>"
            for label, field in _CE_PLUS_REQUIREMENT_FACTS[2:] if row.get(field) not in (None, "")
        )
        blocks.append(
            '<tbody class="finding"><tr class="finding-row">'
            f'<th scope="row"><p class="row-title">{_html(row.get("requirement"))}</p></th>'
            f'<td data-label="Outcome">{_status_word(row.get("status"))} <span>evidence {_html(row.get("state"))}</span></td>'
            f'<td data-label="Proof still needed">{_html(row.get("proof"))}</td></tr>'
            + (f'<tr class="finding-text"><td colspan="3">{facts}</td></tr>' if facts else "")
            + "</tbody>"
        )
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    focus = ' tabindex="0"' if rows else ""
    return (f"<h{level}>{_html(title)}</h{level}><table class=\"register register-findings{scroll}\"{focus}><thead><tr>"
            '<th scope="col">Requirement</th><th scope="col">Outcome</th><th scope="col">Proof still needed</th>'
            f"</tr></thead>{''.join(blocks)}</table>")


def render_ce_plus_html(payload: Mapping[str, Any]) -> str:
    tables = _ce_plus_tables(payload)
    source = _mapping(payload.get("source"))
    items = "".join(f"<span><strong>{_html(label)}:</strong> {_html(text)}</span>" for label, text in _ce_plus_header(payload))
    quality = "".join(
        f"<li><strong>{_html(label)}:</strong> {_html(text)}</li>" for label, text in _ce_plus_quality_lines(payload)
    )
    parts = [
        "<!doctype html>",
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Auditex CE+ practice run</title>",
        _HTML_STYLE,
        "</head><body><header class=\"band\">",
        '<div class="masthead"><div><h1>Auditex CE+ practice run</h1>',
        f'<div class="run-details">{items}</div></div>',
        f'<div class="handling"><p class="report-disclaimer">{_html(payload.get("disclaimer"))}</p></div></div></header>',
        '<nav class="facts" aria-label="Practice run sections"><a href="#quality">Evidence quality</a>'
        '<a href="#next-proof">Next proof</a><a href="#requirements">Requirements</a>'
        '<a href="#assessor-tests">Assessor tests</a></nav><main>',
        f'<section id="quality"><h2>Evidence quality</h2><ul class="practice-facts">{quality}</ul></section>',
        f'<section id="next-proof">{_ce_plus_html_table("Next proof to gather", tables["actions"], _CE_PLUS_ACTION_COLUMNS)}</section>',
        '<section id="requirements"><h2>Requirements</h2>'
        + "".join(
            _ce_plus_requirements_html(_ce_plus_words(theme).capitalize(), rows)
            for theme, rows in tables["themes"].items()
        )
        + "</section>",
        f'<section id="assessor-tests">{_ce_plus_html_table("CE+ assessor tests", tables["tests"], _CE_PLUS_TEST_COLUMNS)}</section>',
        f"<section><h2>Ranking formula</h2><p>{_html(payload.get('ranking_formula'))}</p></section>",
        f"<section><h2>Source</h2><p>{_html(source.get('document_title'))}, {_html(source.get('document_url'))}, "
        f"{_html(source.get('licence'))}. The wording here is Auditex's own.</p></section>",
        "</main></body></html>",
    ]
    return "\n".join(parts) + "\n"
