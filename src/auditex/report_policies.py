"""The policy explanations and verdicts of a run's rule assessment, as the reports show them."""
from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.output_redaction import (
    PROFILE_EXPLAINER,
    RedactionContext,
    assert_snapshot_stable,
    context_for_run,
    redact_output,
)
from azure_tenant_audit.run_files import UnsafeRunFileError

from .report_text import _dict_rows, _mapping, _text


def _unjudged_policies(summary: Mapping[str, Any], explanations: list[dict[str, Any]], heading: Any) -> list[dict[str, Any]]:
    """The SCuBA policies of each collector whose data no finding rule reads, unless the run's rule assessment answers
    them: ``{collector, policies}`` per collector that this run read."""
    from azure_tenant_audit.scuba_precheck import optional_collection_entry

    read = {_text(row.get("name")) for row in _dict_rows(summary.get("collectors")) if row.get("status") in {"ok", "partial"}}
    answered = {row.get("policy_id") for row in [*explanations, *_unexplained_policies(heading)[0]]}
    found: dict[str, list[str]] = {}
    for policy, entry in optional_collection_entry()["policies"].items():
        if entry["collector"] in read and policy not in answered:
            found.setdefault(entry["collector"], []).append(policy)
    return [{"collector": name, "policies": sorted(policies)} for name, policies in sorted(found.items())]


def _unjudged_text(rows: Iterable[Mapping[str, Any]]) -> str:
    rows = list(rows)
    if not rows:
        return ""
    names = " or ".join(row["collector"] for row in rows)
    count = sum(len(row["policies"]) for row in rows)
    return (f"No finding rule reads {names}, so {count} SCuBA policies that rest on that data were not judged. Run "
            "'auditex assess' on the run folder to judge them.")


_ASSESSMENT_FILE = "model_assessment.json"
# The heading of a policy section whose assessment is in the run and cannot be used.
_UNUSABLE_ASSESSMENT: Mapping[str, Any] = {"unusable": True}
UNUSABLE_ASSESSMENT_NOTICE = (
    "The policy assessment of this run (model_assessment.json) could not be used: it is damaged, belongs to another run "
    "or was written in a form this version does not accept. No policy verdict is shown, and none is concluded. Run "
    "'auditex assess' on the run folder to write it again."
)


def _assessment_unusable(heading: Any) -> bool:
    return isinstance(heading, Mapping) and heading.get("unusable") is True


def _load_policy_explanations(run_path: Path, manifest: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Read the optional assessment through the existing run-file guard and fail closed on damage."""
    return _load_policy_section(run_path, manifest)[0]


def _unexplained_policy(row: dict[str, Any], context: RedactionContext) -> dict[str, str]:
    """An assessed policy the report has no explanation for: its id, its verdict and the rule's fixed reason text."""
    from azure_tenant_audit.scuba_assessment import value_rule_verdict

    try:
        verdict = value_rule_verdict(row)
    except (StopIteration, ValueError):
        verdict = "not_assessed"  # a skipped policy has no requirement claim
    detail = _mapping(row.get("rule_precheck"))
    reason = _text(detail.get("reason_text") or row.get("reason_text"))
    return {"policy_id": row["policy_id"], "verdict": verdict,
            "reason": redact_output(reason, profile=PROFILE_EXPLAINER, context=context)}


def _load_policy_section(run_path: Path, manifest: Mapping[str, Any]
                         ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The policy explanation rows and the section heading. The heading names the assessed policies that have no
    explanation to show, with their verdicts; for a Google Workspace assessment it also holds the title and coverage.
    It is None for Microsoft 365 when every policy is explained and for a run without an assessment. An assessment that
    is there but damaged, foreign or refused gives no rows and the heading ``_UNUSABLE_ASSESSMENT``."""
    from azure_tenant_audit.scuba_assessment import (
        GWS_BASELINE,
        derive_explainer,
        value_rule_verdict,
    )

    from .answer_digest import admitted_assessment, gws_coverage

    if not os.path.lexists(run_path / _ASSESSMENT_FILE):
        return [], None
    try:
        # Validated and admitted against the run's own manifest (its run id and its platform's baseline); a Google
        # answer from evidence its projection withheld is shown as the rules answer it without that evidence.
        assessment = admitted_assessment(run_path)
        if assessment["run_id"] != manifest.get("run_id"):
            return [], dict(_UNUSABLE_ASSESSMENT)
        google = assessment.get("baseline") == GWS_BASELINE
        # Assessment files can be changed after creation, so apply the explainer boundary again even for local reports.
        context = context_for_run(run_path)
        rows = []
        for row in assessment["policies"]:
            if "explainer" not in row:
                continue
            # The text is a pure function of the template and the public rule answer: re-derive it and keep
            # a stored explanation only if it matches, so schema-valid tampered text never becomes report content.
            derived = derive_explainer(row)
            if derived is None:
                continue
            safe_derived = redact_output(derived, profile=PROFILE_EXPLAINER, context=context)
            if safe_derived == redact_output(row["explainer"], profile=PROFILE_EXPLAINER, context=context):
                rows.append({"policy_id": row["policy_id"], "verdict": value_rule_verdict(row),
                             "explainer": safe_derived})
        # An explainer the report drops (missing, mismatched or unredactable) leaves its policy named with its verdict.
        shown = {row["policy_id"] for row in rows}
        left_out = [_unexplained_policy(row, context) for row in assessment["policies"] if row["policy_id"] not in shown]
        assert_snapshot_stable(run_path, context.snapshot)
        heading = {"left_out": left_out, "policies": len(assessment["policies"])}
        if google:
            return rows, {"title": GWS_POLICY_EXPLANATIONS_TITLE, "coverage": gws_coverage(assessment), **heading}
        return rows, {"title": POLICY_EXPLANATIONS_TITLE, **heading} if left_out else None
    except (UnsafeRunFileError, MemoryError):
        raise
    except Exception:
        # Invalid, foreign or unredactable optional content is omitted and the report says so; unsafe admission always
        # refuses.
        return [], dict(_UNUSABLE_ASSESSMENT)


# The section title by assessment baseline (design M13 section 9.3). The heading is chosen from the validated
# assessment's baseline when the report is loaded (the bundle's ``policy_explanations``), before any redaction, so
# masking a policy id can never change it; with no heading the Microsoft 365 title stays as it always was.
POLICY_EXPLANATIONS_TITLE = "Policy explanations"
GWS_POLICY_EXPLANATIONS_TITLE = "CISA SCuBA Google Workspace (ScubaGoggles v1.1.0)"


_GWS_COVERAGE_NOTE = re.compile(
    r"Partial: this report covers \d+ of the \d+ SCuBA Google Workspace checks in the shipped catalogue; "
    r"the other \d+ are not in this report\.")


def keep_gws_title(rendered: str, redacted: str, profile: str, context: RedactionContext) -> str:
    """Put the Google section's fixed text back after a redaction pass (design M13 section 9.3).

    The title and the coverage line under it are product text, but the name masking pass can take words of them
    (``Google Workspace``) for a directory person's name. ``rendered`` is the text before the pass and ``redacted``
    the text after it: only where the rendered text carried the title as a heading (Markdown ``##`` or HTML ``<h2>``)
    or the coverage line in its own paragraph is that spot, as the same pass spelled it for the fixed text alone, put
    back byte for byte. Display names never join the field names (``_D5_FIELD_NAMES``) and every other occurrence
    of a masked word stays masked.
    """
    fixed_texts = [(GWS_POLICY_EXPLANATIONS_TITLE, "## ", "\n"), (GWS_POLICY_EXPLANATIONS_TITLE, "<h2>", "</h2>")]
    for note in {match.group(0) for match in _GWS_COVERAGE_NOTE.finditer(rendered)}:
        fixed_texts += [(note, "\n\n", "\n"), (note, '<p class="coverage-note">', "</p>")]
    for text, before, after in fixed_texts:
        if before + text + after not in rendered:
            continue
        masked = redact_output(text, profile=profile, context=context, markup=True)
        if masked != text:
            redacted = redacted.replace(before + masked + after, before + text + after)
    return redacted


def _policy_explanations_heading(heading: Any) -> tuple[str, str | None]:
    """The section title and, for an assessment of part of the Google catalogue, its coverage line (R096)."""
    if not isinstance(heading, Mapping) or heading.get("title") != GWS_POLICY_EXPLANATIONS_TITLE:
        return POLICY_EXPLANATIONS_TITLE, None
    coverage = _mapping(heading.get("coverage"))
    total, assessed = coverage.get("policies"), coverage.get("assessed")
    note = None
    if type(total) is int and type(assessed) is int and 0 <= assessed < total:
        note = (f"Partial: this report covers {assessed} of the {total} SCuBA Google Workspace checks in the shipped "
                f"catalogue; the other {total - assessed} are not in this report.")
    return GWS_POLICY_EXPLANATIONS_TITLE, note


def _unexplained_policies(heading: Any) -> tuple[list[dict[str, Any]], str]:
    """The assessed policies the heading names as having no explanation, and the line that leads them."""
    rows = _dict_rows(heading.get("left_out")) if isinstance(heading, Mapping) else []
    if not rows:
        return [], ""
    return rows, (f"{len(rows)} of the {_text(heading.get('policies'))} assessed policies have no explanation in this "
                  "report. Each one is listed here with its verdict and the reason the rule gave.")


def _unexplained_policy_text(row: Mapping[str, Any]) -> str:
    verdict = _text(row.get("verdict")).replace("_", " ").capitalize()
    reason = _text(row.get("reason")).strip()
    return f"{_text(row.get('policy_id'))} - {verdict}" + (f": {reason}" if reason else "")
