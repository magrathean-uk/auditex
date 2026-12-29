"""Load a run, choose the sections of its report, redact them and render them. ``preview_report`` is the only place that
orders redaction and rendering.
"""
from __future__ import annotations

import csv
import functools
import hashlib
import hmac
import html
import json
from collections.abc import Mapping
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import Any

from azure_tenant_audit.autopilot import (
    build_basic_license_intelligence,
    completed_collector_count,
)
from azure_tenant_audit.citations import build_citation_summary, relative_source
from azure_tenant_audit.evidence_refs import EvidenceIndex
from azure_tenant_audit.output_redaction import (
    PROFILE_LOCAL,
    PROFILE_SHAREABLE,
    PROFILES,
    REASON_CHANGED,
    TEMPORARY_KEY_NOTICE,
    ContextIncompleteError,
    RedactionContext,
    assert_snapshot_stable,
    context_for_run,
    google_customer_id,
    read_normalized_sections,
    redact_output,
    settle_citations,
    snapshot_run,
    temporary_key_note,
    unmatched_names_note,
)
from azure_tenant_audit.private_io import write_private_text
from azure_tenant_audit.run_files import UnsafeRunFileError, read_run_file

from .collector_scope import RunScope, run_scope
from .google_workspace.customer_id import legacy_google_customer_ids
from .report_exports import (
    _CSV_COLUMNS,
    _export_notes,
    _render_csv,
    _render_oscal,
    _render_sarif,
    _run_facts,
    csv_safe_cell,
    export_fingerprint_key,
    export_tenant_scope,
    stable_export_keys,
)
from .report_html import _link_map, _render_html
from .report_markdown import _render_markdown
from .report_policies import (
    _ASSESSMENT_FILE,
    _assessment_unusable,
    _load_policy_section,
    _unexplained_policies,
    _unjudged_policies,
    _unjudged_text,
    keep_gws_title,
)
from .report_reader import (
    _collector_states,
    _export_disposition,
    _integrity_warning,
    _priority_proof_rows,
    _sampled_lists,
    _sampled_rows,
)
from .report_text import (
    _citation,
    _dedupe_citations,
    _dict_rows,
    _integrity_summary,
    _json,
    _mapping,
    _pack_safe,
)
from .run_bundle import RunBundle

FORMAT_EXTENSIONS = {
    "json": ".json",
    "md": ".md",
    "csv": ".csv",
    "html": ".html",
    "sarif": ".sarif.json",
    "oscal": ".oscal.json",
}

_SECTION_ORDER = (
    "summary",
    "local_answer",
    "executive_summary",
    "technical_appendix",
    "reviewer_index",
    "citation_summary",
    "limitations",
    "next_actions",
    "license_profile",
    "auditor_score",
    "attack_paths",
    "control_simulator",
    "baseline_alignment",
    "policy_explanations",
    "report_qa",
    "findings",
    "proof_table",
    "action_plan",
    "api_inventory",
    "normalized",
    "blockers",
    "replay_context",
    "detection_coverage",
    "breach_sweep",
    "public_footprint",
    "manifest",
)


# The one normalized section a report without the evidence itself still reads: the lists cut at a row limit.
_SAMPLES_ONLY = frozenset({"bounded_samples"})


def _load_normalized_sections(run_path: Path, only: frozenset[str] | None = None) -> tuple[dict[str, Any], list[str]]:
    """The normalized sections of a run (those named in ``only``, when given) and the files among all of them that
    cannot be read as JSON."""
    normalized_dir = run_path / "normalized"
    if not normalized_dir.is_dir():
        return {}, []

    sections: dict[str, Any] = {}
    unreadable: list[str] = []
    for path in sorted(normalized_dir.glob("*.json"), key=lambda item: item.name):
        try:
            payload = json.loads(read_run_file(run_path, path.relative_to(run_path)).decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            unreadable.append(path.relative_to(run_path).as_posix())
            continue
        if payload not in ({}, [], None) and (only is None or path.stem in only):
            sections[path.stem] = payload
    return sections, unreadable


def _preview_section_citations(
    *,
    run_path: Path,
    bundle: RunBundle,
    selected_sections: Mapping[str, Any],
    row_sources: Mapping[str, str],
) -> tuple[list[dict[str, Any]], list[str]]:
    citations: list[dict[str, Any]] = []
    missing: list[str] = []

    manifest_path = bundle.path("run-manifest.json")
    if "manifest" in selected_sections:
        if manifest_path.exists():
            citations.append(_citation("run-manifest.json", reason="Run identity and artifact pointers for this preview."))
        else:
            missing.append("run-manifest.json")

    summary_path = bundle._artifact_path("summary_path", "summary.json")
    if "summary" in selected_sections:
        if summary_path.exists():
            citations.append(_citation(relative_source(summary_path, run_path), reason="Top-level run summary for this preview."))
        else:
            missing.append("summary.json")

    report_pack_path, _ = bundle.report_pack()
    report_pack_sections = {
        "executive_summary",
        "technical_appendix",
        "reviewer_index",
        "citation_summary",
        "limitations",
        "next_actions",
        "license_profile",
        "auditor_score",
        "attack_paths",
        "control_simulator",
        "baseline_alignment",
        "report_qa",
        "replay_context",
        "detection_coverage",
        "breach_sweep",
        "public_footprint",
    }
    if report_pack_sections.intersection(selected_sections) or "proof_table" in selected_sections:
        if report_pack_path is not None:
            citations.append(_citation(relative_source(report_pack_path, run_path), reason="Report pack sections used in this preview."))
        else:
            missing.append("reports/report-pack.json")

    if "policy_explanations" in selected_sections:
        citations.append(_citation("model_assessment.json", reason="Validated policy explanations used in this preview."))
    if "local_answer" in selected_sections:
        citations.append(_citation("local_answer.json", reason="Local answer re-checked against the run's rule assessment."))

    for section, reason, default in (
        ("findings", "Finding register used in this preview.", "findings/findings.json"),
        ("action_plan", "Action-plan rows used in this preview.", "reports/action-plan.json"),
    ):
        if section in selected_sections:
            path = row_sources.get(section)
            if path is None:
                missing.append(default)
            else:
                citations.append(_citation(path, reason=reason))

    api_inventory_path, _ = bundle.api_inventory()
    if "api_inventory" in selected_sections:
        if api_inventory_path is not None:
            citations.append(_citation(relative_source(api_inventory_path, run_path), reason="API inventory used in this preview."))
        else:
            missing.append("api-inventory.json")

    blockers_path, _ = bundle.blockers()
    if "blockers" in selected_sections:
        if blockers_path is not None:
            citations.append(_citation(relative_source(blockers_path, run_path), reason="Blocker rows used in this preview."))
        elif not bundle.has_no_blockers():
            missing.append("blockers/blockers.json")

    if "normalized" in selected_sections:
        normalized_dir = run_path / "normalized"
        normalized_paths = sorted(normalized_dir.glob("*.json"), key=lambda item: item.name) if normalized_dir.is_dir() else []
        if normalized_paths:
            citations.extend(
                _citation(relative_source(path, run_path), reason="Normalized evidence section used in this preview.")
                for path in normalized_paths
            )
        else:
            missing.append("normalized/*.json")

    return _dedupe_citations(citations), sorted(set(missing))


def load_report_bundle(run_dir: str | Path, *, shareable: bool = False, evidence: bool = True) -> dict[str, Any]:
    """The sections of a run's report. Without ``evidence`` the ``normalized`` section holds only ``_SAMPLES_ONLY``:
    the records of a large tenant are for a report that prints them."""
    return _load_report_bundle(RunBundle(run_dir), shareable=shareable, evidence=evidence)


def _load_report_bundle(bundle: RunBundle, *, shareable: bool, evidence: bool) -> dict[str, Any]:
    run_path = bundle.run_dir
    only = None if evidence else _SAMPLES_ONLY
    manifest = bundle.manifest()
    fallback_summary = bundle.summary()
    summary = bundle.report_summary()
    integrity = _integrity_summary(bundle.integrity())
    normalized, unreadable = (
        (read_normalized_sections(run_path, only), []) if shareable else _load_normalized_sections(run_path, only))
    live_readiness = _mapping(bundle.live_readiness()[1])
    if live_readiness:
        summary = {**summary, "live_readiness": live_readiness}

    _, report_pack = bundle.report_pack()
    report_pack = _mapping(report_pack)
    finding_rows, findings_path = bundle.finding_rows_with_source()
    action_plan_rows, action_plan_path = bundle.action_plan_rows_with_source()
    sections = {
        "summary": summary,
        "findings": finding_rows,
        "proof_table": bundle.proof_table_rows(),
        "action_plan": action_plan_rows,
        "api_inventory": _mapping(bundle.api_inventory()[1]),
        "normalized": normalized,
        "blockers": bundle.blocker_rows(),
        "manifest": manifest,
    }
    for key in (
        "executive_summary",
        "technical_appendix",
        "reviewer_index",
        "citation_summary",
        "limitations",
        "next_actions",
        "license_profile",
        "auditor_score",
        "attack_paths",
        "control_simulator",
        "baseline_alignment",
        "report_qa",
        "replay_context",
        "detection_coverage",
        "breach_sweep",
        "public_footprint",
    ):
        if key in report_pack:
            sections[key] = report_pack[key]
    explanations, heading = _load_policy_section(run_path, manifest)
    if explanations:
        sections["policy_explanations"] = explanations
    unjudged = _unjudged_policies(summary, explanations, heading)
    if unjudged:
        sections["limitations"] = [
            *_dict_rows(sections.get("limitations")),
            {"surface": "scuba_policies", "status": "not_judged", "message": _unjudged_text(unjudged),
             "collectors": [row["collector"] for row in unjudged]},
        ]
    local_answer = _load_local_answer(run_path)
    if local_answer:
        sections["local_answer"] = local_answer
    row_sources = {name: relative_source(path, run_path) for name, path in (
        ("findings", findings_path), ("action_plan", action_plan_path),
    ) if path is not None}
    bundle = {"run_dir": str(run_path), "manifest": manifest, "summary_json": fallback_summary, "sections": sections,
              "row_sources": row_sources,
              "unjudged_policies": unjudged, "unreadable_normalized": unreadable,
              "integrity": _pack_safe({key: integrity[key] for key in ("status", "summary")}, run_path)}
    if heading is not None:
        # The section's heading, outside the sections: chosen from the validated baseline here, before any redaction.
        # The JSON report repeats only its list of policies without an explanation.
        bundle["policy_explanations"] = heading
    return bundle


def _load_local_answer(run_path: Path) -> dict[str, Any] | None:
    """The run's local answer (``local_answer.json``) re-checked against the run's rule assessment; None when the
    run has none or it is damaged or no longer matches (it is never shown unchecked). Unsafe files still refuse."""
    from .local_answer import ANSWER_PATH, LocalAnswerError, load_answer

    if not (run_path / ANSWER_PATH).exists() and not (run_path / ANSWER_PATH).is_symlink():
        return None
    try:
        answer = load_answer(run_path)
    except (UnsafeRunFileError, MemoryError):
        raise
    except (LocalAnswerError, OSError, ValueError, TypeError, KeyError):
        return None
    return {"status": answer["status"], "reason": answer["reason"],
            "model": answer["model"]["choice"] if answer["model"] else None,
            "counts": answer["counts"], "fixed_text_items": answer["fixed_text_items"],
            "items": [{"item": entry["item"], "policy_id": entry["policy_id"], "verdict": entry["verdict"],
                       "fixed_text": entry["fallback"]} for entry in answer["items"]],
            "text": answer["text"]}


def analyze_report(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    manifest = bundle.manifest()
    report_summary = bundle.report_summary()
    report_pack_path, report_pack_payload = bundle.report_pack()
    report_pack = _mapping(report_pack_payload)
    findings_path, _ = bundle.findings()
    findings = bundle.finding_rows()
    evidence_paths = report_pack.get("evidence_paths")
    if not isinstance(evidence_paths, list):
        evidence_paths = [str(item) for item in manifest.get("artifacts") or [] if str(item)]
    coverage_gaps = report_pack.get("limitations") or report_summary.get("coverage_gaps") or manifest.get("coverage_gaps") or []
    intelligence = build_basic_license_intelligence(
        tenant_name=str(report_summary.get("tenant_name") or manifest.get("tenant_name") or ""),
        platform=str(manifest.get("platform") or report_summary.get("platform") or "m365"),
        overall_status=str(report_summary.get("overall_status") or manifest.get("overall_status") or "unknown"),
        findings=findings,
        evidence_paths=[str(item) for item in evidence_paths],
        coverage_gaps=[dict(item) for item in coverage_gaps if isinstance(item, Mapping)] if isinstance(coverage_gaps, list) else [],
        completed_collectors=completed_collector_count([str(row["status"]) for row in bundle.collector_coverage().values()]),
    )
    citations = _dedupe_citations(
        (
            [_citation(relative_source(report_pack_path, run_path), reason="Report-pack summary and evidence paths analyzed for this run.")]
            if report_pack_path is not None
            else []
        )
        + (
            [_citation(relative_source(findings_path, run_path), reason="Finding register analyzed for this run.")]
            if findings_path is not None and report_pack_path is None
            else []
        )
    )
    evidence_missing: list[str] = []
    if report_pack_path is None:
        evidence_missing.append("reports/report-pack.json")
    if not findings and findings_path is None and report_pack_path is None:
        evidence_missing.append("findings/findings.json")
    return {
        "run_dir": str(run_path),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "evidence_missing": sorted(set(evidence_missing)),
        **intelligence,
    }


class UnknownReportSectionError(ValueError):
    """An --include-section or --exclude-section name that is no report section (review R126): a misspelt exclusion
    must not silently publish the section it meant to drop."""


def validate_section_names(include_sections: list[str] | None, exclude_sections: list[str] | None) -> None:
    """Refuse section names outside ``_SECTION_ORDER``, naming the valid ids."""
    unknown = sorted(
        {str(name) for name in [*(include_sections or []), *(exclude_sections or [])] if str(name) not in _SECTION_ORDER}
    )
    if unknown:
        raise UnknownReportSectionError(
            f"Unknown report section(s): {', '.join(unknown)}. Valid sections: {', '.join(_SECTION_ORDER)}."
        )


def _select_sections(
    bundle: dict[str, Any],
    *,
    include_sections: list[str] | None = None,
    exclude_sections: list[str] | None = None,
) -> dict[str, Any]:
    validate_section_names(include_sections, exclude_sections)
    sections = _mapping(bundle.get("sections"))
    if include_sections is None:
        include = [key for key in _SECTION_ORDER if key in sections]
        include.extend(key for key in sections if key not in include)
    else:
        include = list(include_sections)
    blocked = set(exclude_sections or [])

    selected: dict[str, Any] = {}
    for key in include:
        if key in sections and key not in blocked:
            selected[key] = sections[key]
    return selected


def _default_output_path(run_path: Path, format_name: str) -> Path:
    return run_path / "reports" / f"rendered-report{FORMAT_EXTENSIONS[format_name]}"


def _render_json(selected_sections: dict[str, Any], *, limits: Mapping[str, Any] | None = None) -> str:
    # ``limits`` says beside the sections what they do not hold (``_report_limits``).
    # D5 contract: 2-space indent, sort_keys (via _json), trailing newline so
    # POSIX tools (sha256sum, diff, git) treat the file as line-terminated and
    # downstream concatenation doesn't run files together.
    return _json({**(limits or {}), "sections": selected_sections}) + "\n"


def _offline_live_readiness(*sources: Mapping[str, Any]) -> str | None:
    """Offline bundles never write live-readiness.json; say so instead of leaving the field blank."""
    for source in sources:
        if str(_mapping(source).get("mode") or "").strip().lower() == "offline":
            return "n/a (offline)"
    return None


def _report_limits(findings_available: bool, sampled: list[dict[str, Any]], unjudged: list[dict[str, Any]],
                   heading: Any, integrity: Mapping[str, Any],
                   scope: RunScope) -> dict[str, Any]:
    """The top-level fields of a JSON report beside ``sections``: whether the findings could be read, the hash check of
    the run and, only when there are any, the lists cut at a row limit, the policies nobody judged, the assessed ones
    without an explanation, the collectors the run did not select, whether the
    run was a probe, which judges nothing, and an assessment that could not be used."""
    lists = {"sampled_lists": sampled, "unjudged_policies": unjudged,
             "policies_without_explanation": _unexplained_policies(heading)[0],
             "unselected_collectors": list(scope.left_out)}
    return {"findings_available": findings_available, "integrity": dict(integrity),
            **({"access_check_only": True} if scope.probe else {}),
            **({"policy_assessment_unusable": True} if _assessment_unusable(heading) else {}),
            **{key: rows for key, rows in lists.items() if rows}}


_STRUCTURED_FORMATS = frozenset({"json", "sarif", "oscal"})


def _settle_citations(payload: dict[str, Any]) -> dict[str, Any]:
    """Re-derive the citation list and summary of a redacted payload (``output_redaction.settle_citations``)."""
    return settle_citations(payload)


def _final_pass(content: str, format_name: str, context: RedactionContext, profile: str = PROFILE_SHAREABLE) -> str:
    """The last redaction step over rendered text. The structured formats were redacted as structure before they
    were serialised (their text cannot be edited safely), so they are returned as rendered."""
    if format_name in _STRUCTURED_FORMATS:
        return content
    return keep_gws_title(content, redact_output(content, profile=profile, context=context, markup=True), profile,
                          context)


def _append_html_notice(content: str, paragraph: str) -> str:
    """Keep report notices inside the main landmark, with a fallback for fragments."""
    cut = content.rfind("</main>")
    if cut == -1:
        cut = content.rfind("</body>")
    return content[:cut] + paragraph + content[cut:] if cut != -1 else content + paragraph


def _with_unmatched_names_note(content: str, format_name: str, context: RedactionContext) -> str:
    """Shareable HTML and Markdown reports state, in one fixed line, how many directory people have a name spelling
    that cannot be masked safely in free text (``output_redaction.unmatched_names_note``); other formats are unchanged."""
    note = unmatched_names_note(context)
    if not note or format_name not in {"html", "md"}:
        return content
    if format_name == "md":
        return content.rstrip("\n") + "\n\n" + note + "\n"
    paragraph = f'<p class="name-masking-note">{html.escape(note)}</p>\n'
    return _append_html_notice(content, paragraph)


def _with_temporary_key_notice(content: str, format_name: str, context: RedactionContext) -> str:
    """A report made with a temporary key (a keyless run) says so in its own content, in a place its format keeps
    valid (``output_redaction.temporary_key_note``): a closing Markdown line or HTML paragraph, a closing CSV row
    whose ``id`` is ``pseudonym_notice``, a top-level ``pseudonym_notice`` in JSON, the SARIF run's
    ``auditex.pseudonym_notice`` property and the OSCAL metadata ``remarks``. A report made with the run's private
    key is returned unchanged."""
    note = temporary_key_note(context)
    if not note:
        return content
    if format_name == "md":
        return content.rstrip("\n") + "\n\n" + note + "\n"
    if format_name == "html":
        paragraph = f'<p class="pseudonym-key-note">{html.escape(note)}</p>\n'
        return _append_html_notice(content, paragraph)
    if format_name == "csv":
        buffer = StringIO()
        csv.writer(buffer).writerow(["pseudonym_notice", csv_safe_cell(note), *([""] * (len(_CSV_COLUMNS) - 2))])
        return content + buffer.getvalue()
    document = json.loads(content)
    if format_name == "sarif":
        for run in document.get("runs") or []:
            run.setdefault("properties", {})["auditex.pseudonym_notice"] = note
    elif format_name == "oscal":
        document["assessment-results"]["metadata"]["remarks"] = note
    else:
        document["pseudonym_notice"] = note
    return _json(document) + ("\n" if content.endswith("\n") else "")


class FindingsUnavailableError(ValueError):
    """A findings export with no findings to read: written anyway, it would look like a run without findings."""


def _refuse_empty_findings_export(format_name: str, selected: Mapping[str, Any], findings_available: bool) -> None:
    if format_name in {"sarif", "oscal"} and "findings" not in selected:
        raise FindingsUnavailableError(
            f"a {format_name} export holds findings only, and the findings section is left out; nothing was written")
    if format_name in {"csv", "sarif", "oscal"} and "findings" in selected and not findings_available:
        raise FindingsUnavailableError(
            f"the run's findings are missing or cannot be read, so a {format_name} export would show none; nothing was "
            "written. Restore reports/report-pack.json and findings/findings.json, or run the audit again")


def preview_report(
    *,
    run_dir: str,
    format_name: str,
    include_sections: list[str] | None = None,
    exclude_sections: list[str] | None = None,
    profile: str,
) -> dict[str, Any]:
    """The report as rendered text. ``profile`` is the redaction profile applied to the report's STRUCTURE before it is
    rendered (the free-text keys ``owner``, ``notes`` and the rest can only be recognised there, never in the rendered
    Markdown or HTML) and again, idempotently, over the rendered text. Callers must select a profile explicitly;
    the customer pack passes ``customer_pack``."""
    if format_name not in FORMAT_EXTENSIONS:
        raise ValueError(f"Unsupported report format: {format_name}")
    if profile not in PROFILES:
        raise KeyError(profile)  # a typo must not silently publish under a weaker profile
    validate_section_names(include_sections, exclude_sections)
    before = snapshot_run(run_dir) if profile != PROFILE_LOCAL else None

    # Only the JSON report prints the normalized records. The redaction context reads the names in them by itself.
    evidence = (format_name == "json" and "normalized" not in (exclude_sections or [])
                and (include_sections is None or "normalized" in include_sections))
    reader = RunBundle(run_dir)
    run_path = reader.run_dir
    bundle = _load_report_bundle(reader, shareable=profile != PROFILE_LOCAL, evidence=evidence)
    selected = _select_sections(bundle, include_sections=include_sections, exclude_sections=exclude_sections)
    if format_name in {"csv", "sarif", "oscal"}:
        selected.pop("policy_explanations", None)
        selected.pop("local_answer", None)
    # The Google heading comes from the unredacted, validated baseline, never from the masked rows.
    # The policies without an explanation have no row in the section, so the heading follows the reader's choice of it.
    wanted = (include_sections is None or "policy_explanations" in include_sections) and (
        "policy_explanations" not in (exclude_sections or []))
    heading = bundle.get("policy_explanations") if wanted else None
    all_sections = _mapping(bundle.get("sections"))
    sampled_rows = _sampled_rows(all_sections)
    sampled = _sampled_lists(sampled_rows)
    unjudged = _unjudged_text(bundle["unjudged_policies"])
    states = _collector_states(_mapping(all_sections.get("summary")))
    scope = run_scope(reader)
    notes = _export_notes(bundle, sampled, unjudged)
    run_facts = _run_facts(bundle, sampled, scope)
    citations, evidence_missing = _preview_section_citations(
        run_path=run_path,
        bundle=reader,
        selected_sections=selected,
        row_sources=bundle["row_sources"],
    )
    pack_path, pack_data = reader.report_pack()
    findings_path = bundle["row_sources"].get("findings")
    from_pack = pack_path is not None and relative_source(pack_path, run_path) == findings_path
    finding_data = _mapping(pack_data).get("findings") if from_pack else reader.findings()[1]
    if isinstance(finding_data, Mapping):
        finding_data = finding_data.get("findings")
    findings_available = findings_path is not None and isinstance(finding_data, list) and all(
        isinstance(row, Mapping) for row in finding_data)
    unreadable = reader.unreadable_finding_source()
    findings_available = findings_available and unreadable is None
    if "findings" in selected and not findings_available:
        evidence_missing = sorted({*evidence_missing, unreadable or "findings/findings.json"})
    if "normalized" in selected:
        evidence_missing = sorted({*evidence_missing, *bundle["unreadable_normalized"]})
    if _assessment_unusable(heading) and format_name in {"json", "md", "html"}:
        evidence_missing = sorted({*evidence_missing, _ASSESSMENT_FILE})
    _refuse_empty_findings_export(format_name, selected, findings_available)
    # Finding-to-proof anchors are settled from the unmasked sections, before masking can make two labels equal.
    links = _link_map(selected)
    # Waiver outcomes too: masking can make two ids, and so a waiver and the wrong finding, equal.
    dispositions = [_export_disposition(row) for row in _dict_rows(selected.get("findings"))]
    integrity = bundle["integrity"]
    integrity_warning = _integrity_warning(integrity)
    manifest = reader.manifest()
    ids = legacy_google_customer_ids(manifest)
    resolved_priority_rows: frozenset[int] = frozenset()
    if format_name in {"md", "html"} and findings_available:
        _, candidates = _priority_proof_rows(selected)
        evidence_index = EvidenceIndex(run_path)
        evidence_index.prime(row for _, row in candidates)
        resolved_priority_rows = frozenset(index for index, row in candidates if evidence_index.resolve(row).resolved)
    renderers = {
        "json": functools.partial(_render_json, limits=_report_limits(
            findings_available, sampled_rows, bundle["unjudged_policies"], heading, integrity, scope)),
        "md": functools.partial(_render_markdown, policy_heading=heading, findings_available=findings_available,
                                profile=profile, sampled=sampled, unjudged=unjudged, states=states,
                                dispositions=dispositions, integrity_warning=integrity_warning, scope=scope,
                                resolved_priority_rows=resolved_priority_rows),
        "csv": functools.partial(_render_csv, notes=[*notes, *([scope.note] if scope.probe else [])], dispositions=dispositions),
        "html": functools.partial(_render_html, policy_heading=heading, findings_available=findings_available,
                                  links=links, profile=profile, sampled=sampled, unjudged=unjudged, states=states,
                                  dispositions=dispositions, integrity_warning=integrity_warning,
                                  scope=scope, resolved_priority_rows=resolved_priority_rows),
        "sarif": functools.partial(_render_sarif, notes=notes, run=ids.scrub_legacy_output(run_facts)),
        "oscal": functools.partial(_render_oscal, notes=notes, run=ids.scrub_legacy_output(run_facts),
                                   tenant_scope=export_tenant_scope(manifest)),
    }
    if profile == PROFILE_LOCAL:
        return ids.scrub_legacy_output({
            "format": format_name,
            "content": (functools.partial(renderers[format_name], citations=citations) if format_name in {"html", "md"}
                        else renderers[format_name])(ids.scrub_legacy_output(selected)),
            "sections": list(selected.keys()),
            "citations": citations,
            "citation_summary": build_citation_summary(citations),
            "evidence_missing": evidence_missing,
            "integrity": integrity,
        })
    # The output redaction boundary: the sections are redacted as structure before rendering (so key-based
    # rules such as privileged-user names apply in every format) and the rendered text is passed through the
    # same function again (idempotent) as the last step. Citations above were built from the real paths.
    redaction = context_for_run(run_path)
    # The run's Google customer id is masked wherever it appears, also in free text of an export
    # that leaves the manifest section out.
    customer_ids = {
        value for value in (google_customer_id(manifest.get(key)) for key in ("customer_id", "tenant_id")) if value
    }
    if customer_ids:
        redaction = replace(redaction, protected_ids=redaction.protected_ids | customer_ids)
    render = renderers[format_name]
    if format_name in {"md", "html"} and redaction.temporary_key:
        render = functools.partial(render, temporary_key=True)  # the warning leads the document, before any register
    if format_name in {"sarif", "oscal"}:
        # Review R066: dedup keys come from the unredacted findings, before redaction. With the operator's private key
        # the keys are scoped to the tenant, so they are the same in every run of it and reveal nothing to a
        # recipient. Without the key or a usable tenant scope, a secret derived from the run's own pseudonym
        # key scopes those IDs to the run.
        rows = _dict_rows(selected.get("findings"))
        run_secret = hmac.new(redaction.key, b"auditex|export-ids", hashlib.sha256).digest()
        secret = export_fingerprint_key()
        tenant_scope = export_tenant_scope(manifest) if secret is not None else None
        if secret is None or tenant_scope is None:
            tenant_scope = f"run/{hmac.new(run_secret, b'scope', hashlib.sha256).hexdigest()}"
        stable_keys = stable_export_keys(rows, tenant_scope, secret if secret is not None else run_secret)
        render = functools.partial(
            renderers[format_name],
            stable_keys=stable_keys,
            dispositions=dispositions,
            withhold_waiver_reason=True,
            run=ids.scrub_legacy_output(redact_output(run_facts, profile=profile, context=redaction)),
        )
    # Masking can make two citations equal: every nested citation list, count and summary is re-derived after
    # redaction, before any format renders the sections.
    safe_sections = _settle_citations(ids.scrub_legacy_output(redact_output(selected, profile=profile, context=redaction)))
    safe_citations = _settle_citations(
        {"citations": redact_output(citations, profile=profile, context=redaction), "citation_summary": None}
    )
    if format_name in {"html", "md"}:
        render = functools.partial(render, citations=safe_citations["citations"])
    content = _final_pass(
        _with_temporary_key_notice(
            _with_unmatched_names_note(render(safe_sections), format_name, redaction), format_name, redaction
        ),
        format_name,
        redaction,
        profile,
    )
    # What was read to build the sections, what discovery read and what is on disk now must be the same files:
    # a run changed while the report was built is refused, never published half old, half new.
    if before != redaction.snapshot:
        raise ContextIncompleteError((("<run>", REASON_CHANGED),))
    assert_snapshot_stable(run_path, redaction.snapshot)
    result = {
        "format": format_name,
        "content": content,
        "sections": list(selected.keys()),
        "citations": safe_citations["citations"],
        "citation_summary": safe_citations["citation_summary"],
        "evidence_missing": evidence_missing,
        "integrity": integrity,
    }
    if redaction.temporary_key:
        result["pseudonym_notice"] = TEMPORARY_KEY_NOTICE
    return ids.scrub_legacy_output(result)


def render_report(
    *,
    run_dir: str,
    format_name: str,
    include_sections: list[str] | None = None,
    exclude_sections: list[str] | None = None,
    output_path: str | None = None,
    profile: str,
) -> dict[str, Any]:
    preview = preview_report(
        run_dir=run_dir,
        format_name=format_name,
        include_sections=include_sections,
        exclude_sections=exclude_sections,
        profile=profile,
    )
    target = Path(output_path) if output_path else _default_output_path(Path(run_dir), format_name)
    # A rendered report holds the same tenant metadata as the bundle: 0600 in a 0700 directory whatever the umask.
    write_private_text(target, preview["content"])
    result = {"format": format_name, "output_path": str(target), "sections": preview["sections"],
              "evidence_missing": preview["evidence_missing"], "integrity": preview["integrity"]}
    if "pseudonym_notice" in preview:
        result["pseudonym_notice"] = preview["pseudonym_notice"]
    return result
