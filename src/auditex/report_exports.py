"""The CSV, SARIF and OSCAL exports."""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, date
from io import StringIO
from typing import Any

from azure_tenant_audit.autopilot import is_evidence_gap
from azure_tenant_audit.tenant_identity import canonical_tenant_uuid
from azure_tenant_audit.waivers import waiver_expiry

from .collector_scope import RunScope
from .report_policies import UNUSABLE_ASSESSMENT_NOTICE, _assessment_unusable
from .report_reader import (
    _collector_states,
    _disposition_at,
    _first_reader_coverage_rows,
    _gap_collectors,
    _integrity_warning,
)
from .report_text import (
    _SEVERITY_RANK,
    _dict_rows,
    _display_data,
    _json,
    _mapping,
    _provider_label,
    _provider_platform,
    _text,
    display_text,
    markdown_inline,
)

_SARIF_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
    "informational": "none",
}
# GitHub Code Scanning accepts at most this many tags for a rule.
_SARIF_TAG_LIMIT = 20
# References per finding in a SARIF or OSCAL export; ``auditex.evidence_total`` gives the full number when there are more.
_EXPORT_EVIDENCE_LIMIT = 10
_NOT_ASSESSED_REMARK = (
    "The check could not be judged from what the run read: this records missing evidence, not a failed control."
)


AUDITEX_SARIF_TOOL_URI = "https://github.com/magrathean-uk/auditex"
AUDITEX_OSCAL_NS = "https://magrathean.uk/auditex/oscal"
_CSV_COLUMNS = (
    "id",
    "title",
    "severity",
    "status",
    "rule_id",
    "collector",
    "affected_objects",
    "impact",
    "remediation",
    "expected_value",
    "framework_mappings",
    # Later columns go at the end, so that the position of the earlier ones stays the same.
    "returned_value",
    "description",
    "confidence",
    "evidence",
    "disposition",
    "waiver_expires_on",
)


def _csv_sort_key(row: Mapping[str, Any]) -> tuple:
    """Deterministic sort key for CSV rows.

    Severity desc (critical → high → medium → low → info → unknown), then
    rule_id, then record_key (from the first evidence_ref), then id. This
    keeps the CSV byte-stable across runs of the same input — D4
    contract.
    """
    severity = str(row.get("severity") or "").strip().lower()
    severity_rank = _SEVERITY_RANK.get(severity, 99)
    rule_id = str(row.get("rule_id") or "")
    record_key = ""
    refs = row.get("evidence_refs")
    if isinstance(refs, list) and refs:
        first = refs[0]
        if isinstance(first, Mapping):
            record_key = str(first.get("record_key") or "")
    finding_id = str(row.get("id") or "")
    return (severity_rank, rule_id, record_key, finding_id)


# Review R129: the closing row of a CSV that holds action-plan rows because the findings section was not selected.
CSV_ACTION_PLAN_NOTICE = (
    "Rows above are action plan items, not findings: the findings section was not selected for this export."
)


def _export_notes(bundle: Mapping[str, Any], sampled: list[str], unjudged: str = "") -> list[str]:
    """What a CSV, SARIF or OSCAL export must say about its own limits: these formats carry findings only."""
    notes = []
    if warning := _integrity_warning(_mapping(bundle.get("integrity"))):
        notes.append(warning)
    if _assessment_unusable(bundle.get("policy_explanations")):
        notes.append(UNUSABLE_ASSESSMENT_NOTICE)
    elif _mapping(bundle.get("sections")).get("policy_explanations") or bundle.get("policy_explanations"):
        notes.append("The policy verdicts of the run's rule assessment are not included in this export.")
    if sampled:
        notes.append("Some lists were read only up to a row limit, and records past the limit were not read: "
                     + "; ".join(sampled) + ".")
    if unjudged:
        notes.append(unjudged)
    return notes


def _csv_row(row: Mapping[str, Any], disposition: str | None) -> dict[str, Any]:
    """One CSV row: the finding's own fields, where its evidence is, and how its status counts today (``disposition``,
    None for an action-plan row). ``status`` stays as the run recorded it."""
    evidence = [
        f"{artifact} ({record})" if record else artifact
        for artifact, record in ((_text(ref.get("artifact_path")).strip(), _text(ref.get("record_key")).strip())
                                 for ref in _dict_rows(row.get("evidence_refs")))
        if artifact or record
    ]
    expiry = waiver_expiry(row)
    return {**row, "evidence": "; ".join(evidence), "disposition": disposition or "",
            "waiver_expires_on": expiry.isoformat() if expiry else ""}


def _render_csv(selected_sections: dict[str, Any], *, notes: Iterable[str] = (),
                dispositions: list[str] | None = None) -> str:
    # Finding rows; action-plan rows only when the findings section was left out (never for a run with no findings),
    # and then a closing ``row_source`` row says so.
    from_action_plan = "findings" not in selected_sections
    source = "action_plan" if from_action_plan else "findings"
    rows = sorted(
        (_csv_row(row, None if from_action_plan else _disposition_at(row, position, dispositions))
         for position, row in enumerate(_dict_rows(selected_sections.get(source)))),
        key=_csv_sort_key)
    buffer = StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(_CSV_COLUMNS), extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({column: csv_safe_cell(row.get(column, "")) for column in _CSV_COLUMNS})
    if from_action_plan and rows:
        csv.writer(buffer).writerow(
            ["row_source", csv_safe_cell(CSV_ACTION_PLAN_NOTICE), *([""] * (len(_CSV_COLUMNS) - 2))]
        )
    for note in notes:
        csv.writer(buffer).writerow(["row_source", csv_safe_cell(note), *([""] * (len(_CSV_COLUMNS) - 2))])
    return buffer.getvalue()


# A spreadsheet reads a text cell that starts with one of these as a formula (OWASP CSV injection); tab and carriage
# return are on the list for the same reason, though `display_text` already writes them as visible `<U+0009>` and
# `<U+000D>`.
_CSV_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")
# Where the list separator is a semicolon, a spreadsheet splits a cell at each one and reads the rest as a new cell.
_CSV_SPLIT_FORMULA = re.compile(r';(?=[\s"]*[=+\-@])')


def csv_safe_cell(value: Any) -> str:
    """The text of one CSV cell, with a single quote in front of any text that starts a spreadsheet formula, also where
    a spreadsheet that separates at semicolons would start a new cell.

    Every CSV writer in the product goes through this helper. A number the code writes itself (an `int` or `float`,
    never text that merely looks like one) stays numeric, so `-5` stays `-5`.
    """
    text = _csv_value(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return text
    text = _CSV_SPLIT_FORMULA.sub(";'", text)
    return "'" + text if text.startswith(_CSV_FORMULA_LEADS) else text


def _csv_value(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(_display_data(value), sort_keys=True)
    return display_text(value)


def _sarif_rule_help_markdown(finding: Mapping[str, Any]) -> str:
    """Build a Markdown help block for a SARIF rule.

    GitHub Code Scanning surfaces ``help.markdown`` in the Security UI;
    a structured block (description / impact / remediation / mapped controls /
    references) makes findings actionable inline rather than forcing operators
    to open the auditex bundle to figure out what a rule means. Every value can
    hold tenant text, so each is escaped to show literally.
    """
    parts: list[str] = []
    title = markdown_inline(finding.get("title")) or markdown_inline(finding.get("rule_id")) or "Auditex finding"
    parts.append(f"## {title}")
    description = markdown_inline(finding.get("description"))
    if description:
        parts.append(f"**Description:** {description}")
    impact = markdown_inline(finding.get("impact"))
    if impact:
        parts.append(f"**Impact:** {impact}")
    remediation = markdown_inline(finding.get("remediation"))
    if remediation:
        parts.append(f"**Remediation:** {remediation}")
    severity = markdown_inline(finding.get("severity"))
    if severity:
        parts.append(f"**Severity:** {severity}")
    framework_mappings = (
        finding.get("framework_mappings")
        if isinstance(finding.get("framework_mappings"), Mapping)
        else {}
    )
    if framework_mappings:
        rows: list[str] = []
        for framework, controls in sorted(framework_mappings.items()):
            if isinstance(controls, list) and controls:
                control_text = ", ".join(filter(None, map(markdown_inline, controls)))
                if control_text:
                    rows.append(f"- **{markdown_inline(framework)}**: {control_text}")
        if rows:
            parts.append("**Mapped controls:**\n\n" + "\n".join(rows))
    references = finding.get("references")
    if isinstance(references, list) and references:
        ref_lines = "\n".join(f"- {ref}" for ref in filter(None, map(markdown_inline, references)))
        if ref_lines:
            parts.append("**References:**\n\n" + ref_lines)
    return "\n\n".join(parts)


def _sarif_message(text: str) -> str:
    """Plain message text: SARIF reads ``[text](target)`` in it as a link, so backslashes and brackets are escaped."""
    return re.sub(r"([\\\[\]])", r"\\\1", text)


def _sarif_help_uri(rule_id: str, *, platform: str = "") -> str:
    """Per-rule help URI surfaced by GitHub Code Scanning.

    Until per-rule docs pages exist on a stable site, point at the canonical
    rule catalog. URL is deterministic per rule_id so dedup is stable.
    """
    if platform == "google_workspace" or rule_id.startswith("google."):
        return f"{AUDITEX_SARIF_TOOL_URI}/blob/main/src/auditex/google_workspace/findings.py#{rule_id}"
    return f"{AUDITEX_SARIF_TOOL_URI}/blob/main/configs/finding-templates.json#{rule_id}"


def _sarif_finding_fingerprint(finding: Mapping[str, Any]) -> str:
    """Stable, content-derived SHA-256 hex digest for SARIF dedup.

    Includes ``rule_id``, the finding ``id``, and the first evidence_ref's
    ``record_key`` (when present). All three are stable across runs of the
    same tenant — re-running auditex against the same posture should
    produce the same fingerprints, which is what GitHub Code Scanning's
    dedup contract requires for its alert tracking.

    Excludes wall-clock and run-derived fields so a re-run against a
    static bundle yields byte-identical fingerprints.
    """
    return hashlib.sha256(_sarif_fingerprint_payload(finding).encode("utf-8")).hexdigest()


def _sarif_fingerprint_payload(finding: Mapping[str, Any]) -> str:
    rule_id = _text(finding.get("rule_id"))
    finding_id = _text(finding.get("id"))
    record_key = ""
    refs = finding.get("evidence_refs")
    if isinstance(refs, list) and refs:
        first = refs[0]
        if isinstance(first, Mapping):
            record_key = _text(first.get("record_key"))
    return f"{rule_id}|{finding_id}|{record_key}"


def _affected_values(finding: Mapping[str, Any]) -> list[Any]:
    affected = finding.get("affected_objects")
    return affected if isinstance(affected, list) else []


# Review R066: the operator's private key for dedup-stable shareable SARIF and OSCAL ids. Unset, a shareable export
# keeps per-run ids (private, but a new alert set on each upload); the local ``report render`` route stays stable.
EXPORT_FINGERPRINT_KEY_ENV = "AUDITEX_EXPORT_FINGERPRINT_KEY"
_EXPORT_FINGERPRINT_KEY_MIN = 16


def export_fingerprint_key(environ: Mapping[str, str] | None = None) -> bytes | None:
    """The key from ``AUDITEX_EXPORT_FINGERPRINT_KEY``, or ``None`` when it is unset or blank. A key shorter than 16
    characters is refused; the error never repeats the value."""
    value = (os.environ if environ is None else environ).get(EXPORT_FINGERPRINT_KEY_ENV)
    if value is None or not value.strip():
        return None
    if len(value.strip()) < _EXPORT_FINGERPRINT_KEY_MIN:
        raise ValueError(
            f"{EXPORT_FINGERPRINT_KEY_ENV} must be at least {_EXPORT_FINGERPRINT_KEY_MIN} characters of private, "
            "random text; it keys the dedup ids of shareable SARIF and OSCAL exports."
        )
    return value.strip().encode("utf-8")


def stable_export_keys(findings: list[dict[str, Any]], tenant_id: str, secret: bytes) -> list[dict[str, Any]]:
    """Review R066: dedup keys for shareable SARIF and OSCAL, one per finding row, from the UNREDACTED finding.

    A shareable export pseudonymises ids with the run's own key, so a fingerprint taken after redaction changes on
    every run. These keys are HMAC-SHA256 digests under the operator's private ``secret``
    (``AUDITEX_EXPORT_FINGERPRINT_KEY``), over the tenant id and the finding, taken before redaction: the same finding
    of the same tenant gets the same keys in every run. The secret never leaves the machine, so a recipient who knows
    the tenant id and guesses a user name or domain still cannot test the guess against the digests.
    """
    tenant = tenant_id.strip().lower()

    def digest(label: str, text: str) -> str:
        return hmac.new(secret, f"auditex|{label}|{tenant}|{text}".encode(), hashlib.sha256).hexdigest()

    keys: list[dict[str, Any]] = []
    for finding in findings:
        affected = _affected_values(finding)
        keys.append(
            {
                "fingerprint": digest("fingerprint", _sarif_fingerprint_payload(finding)),
                "finding": digest("finding", _text(finding.get("id"))),
                "affected": digest("affected", ",".join(_text(item) for item in affected)) if affected else None,
                "subjects": [digest("subject", _text(item)) for item in affected if _text(item).strip()],
            }
        )
    return keys


def export_tenant_scope(manifest: Mapping[str, Any]) -> str | None:
    """Use the Entra UUID or Google Workspace domain to scope shareable finding deduplication."""
    platform = _text(manifest.get("platform")).strip().lower() or "m365"
    if platform == "m365":
        return canonical_tenant_uuid(manifest.get("tenant_id"))
    domain = _text(manifest.get("workspace_domain")).strip().lower()
    return f"google_workspace/{domain}" if domain else None


_WITHHELD_WAIVER_REASON = "the waiver reason is withheld from shareable output"


def _waiver_justification(finding: Mapping[str, Any], *, withhold_reason: bool = False) -> str:
    """Why an accepted finding is accepted. A shareable export withholds the operator's free-text reason (it can name
    a customer id or person in any spelling, which pattern matching cannot be trusted to find) and keeps only the
    structured facts: that a waiver applies and the date it expires."""
    waiver = finding.get("waiver") if isinstance(finding.get("waiver"), Mapping) else {}
    if withhold_reason:
        expires = _text(waiver.get("expires_on")).strip()
        try:
            expiry = f", expires {date.fromisoformat(expires).isoformat()}" if expires else ""
        except ValueError:
            expiry = ""
        return f"Accepted risk under a waiver{expiry}; {_WITHHELD_WAIVER_REASON}"
    reason = _text(waiver.get("reason") or waiver.get("comment")).strip()
    return reason or f"Accepted risk (status {_text(finding.get('status'))})"


def _run_facts(bundle: Mapping[str, Any], sampled: list[str], scope: RunScope) -> dict[str, dict[str, Any]]:
    """What a SARIF or OSCAL export states about its run, whichever sections the reader selected: identity, dates and
    coverage, in the ``manifest`` and ``summary`` shape the two renderers read."""
    manifest = _mapping(bundle.get("manifest"))
    summary = _mapping(_mapping(bundle.get("sections")).get("summary"))
    keys = ("platform", "tenant_name", "run_id", "created_utc", "duration_seconds", "overall_status",
            "surface_coverage", "coverage_gaps")
    return {
        "manifest": {key: manifest[key] for key in (*keys, "resumed_utc", "schema_contract_version") if key in manifest},
        "summary": {**{key: summary[key] for key in (*keys, "schema_version") if key in summary},
                    "collectors": _collector_states(summary), "sampled_lists": sampled, "scope_note": scope.note},
    }


def _run_coverage(summary: Mapping[str, Any], manifest: Mapping[str, Any]) -> tuple[str, list[dict[str, Any]], str]:
    """The run status, each surface that was not read in full with the collectors behind it, and what an export has to
    say about that: "" only for a run with status ``ok`` whose every surface is recorded as read in full, no list cut at
    a row limit."""
    sections = {"summary": summary, "manifest": manifest}
    status = _text(summary.get("overall_status") or manifest.get("overall_status")).strip()
    surfaces = _first_reader_coverage_rows(sections, "surface_coverage")
    gaps = {_text(gap.get("surface")): gap for gap in _first_reader_coverage_rows(sections, "coverage_gaps")}
    states = _dict_rows(summary.get("collectors"))
    incomplete = [
        {"surface": _text(row.get("surface"), "unknown"), "status": _text(row.get("status"), "unknown"),
         "collectors": sorted(_gap_collectors(gaps.get(_text(row.get("surface")), {}), states))}
        for row in surfaces if row.get("status") != "complete"
    ]
    sampled = summary.get("sampled_lists") or []
    if status == "ok" and surfaces and not incomplete and not sampled:
        return status, incomplete, ""
    named = [f"{row['surface']} ({': '.join(filter(None, [row['status'], ', '.join(row['collectors'])]))})"
             for row in incomplete]
    parts = [f"Run status: {status or 'not recorded'}"]
    if named:
        parts.append(f"not read in full: {', '.join(named)}")
    elif not surfaces:
        parts.append("coverage per surface: not recorded")
    if sampled:
        parts.append(f"read only up to a row limit: {', '.join(sampled)}")
    return status, incomplete, (
        "; ".join(parts) + ". Findings that rest on what was not read are missing from this file, so a missing result "
        "does not mean that a problem was fixed or that a control is met.")


def _sarif_rule_view(findings: list[dict[str, Any]], shipped: Mapping[str, Any]) -> dict[str, Any]:
    """The rule behind ``findings``, worded for all of them: the shipped rule text, else the text they share. Text that
    belongs to one finding stays with its result."""
    view = dict(findings[0])
    for key in ("title", "description", "impact", "remediation"):
        texts = {_text(finding.get(key)) for finding in findings}
        shared = next(iter(texts)) if len(texts) == 1 else ""
        # A Microsoft 365 rule has no title of its own; the inventory derives one from its id.
        view[key] = (shared or shipped.get(key)) if key == "title" else (shipped.get(key) or shared)
    return view


def _sarif_artifact_uri(finding: Mapping[str, Any]) -> str:
    """The run file a result points at, relative to the run folder: the first evidence file, else the findings."""
    from urllib.parse import quote

    refs = finding.get("evidence_refs")
    for ref in refs if isinstance(refs, list) else []:
        path = _text(_mapping(ref).get("artifact_path")).strip()
        if path and not path.startswith("/") and ".." not in path.split("/"):
            return quote(path, safe="/")
    return "findings/findings.json"


def render_sarif(
    *,
    findings: list[dict[str, Any]] | None,
    summary: Mapping[str, Any] | None,
    manifest: Mapping[str, Any] | None,
    stable_keys: list[dict[str, Any]] | None = None,
    dispositions: list[str] | None = None,
    withhold_waiver_reason: bool = False,
    notes: Iterable[str] = (),
) -> dict[str, Any]:
    """SARIF 2.1.0 for the findings of a run. ``stable_keys`` (``stable_export_keys``, aligned with ``findings``)
    replace the fingerprints a shareable export would otherwise take from pseudonymised ids; ``dispositions``
    (aligned too) are the waiver outcomes worked out on the unredacted rows. A finding that only records missing
    evidence (``is_evidence_gap``) is a result of kind ``open``, and a run that was not complete says so."""
    from .rules import list_rule_inventory

    findings_rows = [dict(item) for item in (findings or []) if isinstance(item, Mapping)]
    summary_dict = _mapping(summary)
    manifest_dict = _mapping(manifest)
    platform = _provider_platform(summary_dict, manifest_dict)
    platform_label = _provider_label(platform)

    status, incomplete, coverage_text = _run_coverage(summary_dict, manifest_dict)

    rule_index: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for finding in findings_rows:
        rule_id = _text(finding.get("rule_id") or finding.get("id"))
        if rule_id:
            by_rule.setdefault(rule_id, []).append(finding)
    shipped = {row["name"]: row for row in list_rule_inventory()} if by_rule else {}
    for rule_id, rule_findings in by_rule.items():
        finding = _sarif_rule_view(rule_findings, shipped.get(rule_id, {}))
        rule_index[rule_id] = len(rules)
        framework_mappings = finding.get("framework_mappings") if isinstance(finding.get("framework_mappings"), Mapping) else {}
        tags: list[str] = []
        for framework, controls in framework_mappings.items():
            if not isinstance(controls, list):
                continue
            for control in controls:
                control_text = _text(control).strip()
                if control_text:
                    tags.append(f"{framework}:{control_text}")
        category = _text(finding.get("category"))
        tags = sorted({*tags, *([f"category:{category}"] if category else [])})
        properties: dict[str, Any] = {"tags": tags}
        if len(tags) > _SARIF_TAG_LIMIT:
            # ``auditex.tags`` keeps the ones cut here; the category is never cut.
            tags.sort(key=lambda tag: not tag.startswith("category:"))
            properties = {"tags": sorted(tags[:_SARIF_TAG_LIMIT]), "auditex.tags": sorted(tags)}
        help_text = (
            _text(finding.get("remediation"))
            or _text(finding.get("description"))
            or "See Auditex finding for remediation guidance."
        )
        rules.append(
            {
                "id": rule_id,
                "name": rule_id.replace(".", "_"),
                "shortDescription": {"text": _text(finding.get("title")) or rule_id},
                "fullDescription": {"text": _text(finding.get("description")) or _text(finding.get("title")) or rule_id},
                "help": {
                    "text": help_text,
                    "markdown": _sarif_rule_help_markdown(finding),
                },
                "helpUri": _sarif_help_uri(rule_id, platform=platform),
                "defaultConfiguration": {
                    "level": "none" if is_evidence_gap(finding)
                    else _SARIF_LEVELS.get(_text(finding.get("severity")).lower(), "warning")
                },
                "properties": properties,
            }
        )

    results: list[dict[str, Any]] = []
    for position, finding in enumerate(findings_rows):
        rule_id = _text(finding.get("rule_id") or finding.get("id"))
        if not rule_id:
            continue
        disposition = _disposition_at(finding, position, dispositions)
        if disposition == "closed":
            continue
        stable = stable_keys[position] if stable_keys is not None and position < len(stable_keys) else None
        affected = finding.get("affected_objects")
        fingerprint = stable["fingerprint"] if stable else _sarif_finding_fingerprint(finding)
        # Code Scanning tells alerts apart by this one partial fingerprint. Without it, two results of a rule in the
        # same evidence file would be one alert.
        partial_fingerprints = {"primaryLocationLineHash": fingerprint}
        if isinstance(affected, list) and affected:
            partial_fingerprints["affected"] = stable["affected"] if stable else ",".join(_text(item) for item in affected)
        gap = is_evidence_gap(finding)
        title, description = _text(finding.get("title")).strip(), _text(finding.get("description")).strip()
        message = title or description or rule_id
        if title and description and description != title:
            message = f"{title}{'' if title.endswith(('.', '!', '?')) else '.'} {description}"
        # The schema allows no repeated logical location, and a tenant can hold two objects of one name.
        names = dict.fromkeys(_text(target) for target in (affected if isinstance(affected, list) else []))
        result_entry = {
            "ruleId": rule_id,
            "ruleIndex": rule_index.get(rule_id, 0),
            **({"kind": "open"} if gap else {}),
            "level": "none" if gap else _SARIF_LEVELS.get(_text(finding.get("severity")).lower(), "warning"),
            "message": {"text": _sarif_message(message)},
            "locations": [
                {
                    # Code Scanning needs a file and a region. The file is the evidence in the run folder; the region is
                    # its start, because the record is named by its key in ``auditex.evidence``, not by a line.
                    "physicalLocation": {
                        "artifactLocation": {"uri": _sarif_artifact_uri(finding)},
                        "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
                    },
                    "logicalLocations": [
                        {"name": name, "kind": _text(finding.get("category"), "cloud-resource")}
                        for name in names or [_text(finding.get("collector"), "auditex")]
                    ],
                }
            ],
            # Stable per-finding fingerprint for GitHub Code Scanning dedup
            # across runs. Content-derived (rule_id + id + record_key); the
            # ``auditex/v1`` key is the version sentinel — bumping the
            # algorithm in a future release means a new key.
            "fingerprints": {"auditex/v1": fingerprint},
            "partialFingerprints": partial_fingerprints,
            "properties": {
                "auditex.finding_id": _text(finding.get("id")),
                "auditex.severity": _text(finding.get("severity")),
                "auditex.collector": _text(finding.get("collector")),
                "auditex.category": _text(finding.get("category")),
            },
        }
        for key in ("impact", "remediation", "returned_value"):
            if finding.get(key) not in (None, "", [], {}):
                result_entry["properties"][f"auditex.{key}"] = finding[key]
        if disposition == "accepted":
            result_entry["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": _waiver_justification(finding, withhold_reason=withhold_waiver_reason),
                }
            ]
        confidence = _text(finding.get("confidence"))
        if confidence:
            result_entry["properties"]["auditex.confidence"] = confidence
        refs = finding.get("evidence_refs")
        evidence: list[dict[str, Any]] = []
        evidence_count = 0
        for ref in refs if isinstance(refs, list) else []:
            if not isinstance(ref, Mapping):
                continue
            evidence_count += 1
            if len(evidence) == _EXPORT_EVIDENCE_LIMIT:
                continue
            evidence.append({
                key: ref[key]
                for key in ("artifact_path", "record_key", "json_pointer", "content_hash", "resolved")
                if ref.get(key) not in (None, "")
            })
        if evidence:
            result_entry["properties"]["auditex.evidence"] = evidence
        if evidence_count > _EXPORT_EVIDENCE_LIMIT:
            result_entry["properties"]["auditex.evidence_total"] = evidence_count
        results.append(result_entry)

    # What was not read in full is a warning; what the run never set out to read is a note.
    notifications = [
        {"level": level, "message": {"text": _sarif_message(text)}}
        for level, text in (("warning", coverage_text), ("note", _text(summary_dict.get("scope_note")))) if text
    ]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "auditex",
                        "informationUri": AUDITEX_SARIF_TOOL_URI,
                        "version": _text(manifest_dict.get("schema_contract_version") or summary_dict.get("schema_version")),
                        "rules": rules,
                    }
                },
                "automationDetails": {
                    "id": _text(manifest_dict.get("run_id") or summary_dict.get("run_id") or "auditex-run"),
                    "description": {
                        "text": f"Auditex {platform_label} audit run for tenant {_text(summary_dict.get('tenant_name'), 'unknown')}"
                        + "".join(f". {note.rstrip('.')}" for note in notes),
                    },
                },
                "invocations": [
                    {
                        "executionSuccessful": status == "ok",
                        **({"toolExecutionNotifications": notifications} if notifications else {}),
                    }
                ],
                "properties": {
                    "auditex.platform": platform,
                    "auditex.run_status": status or "unknown",
                    "auditex.coverage_complete": not coverage_text,
                    **({"auditex.incomplete_surfaces": incomplete} if incomplete else {}),
                },
                "results": results,
            }
        ],
    }


def _oscal_timestamp(value: Any) -> str | None:
    """An ISO 8601 time as the OSCAL ``date-time-with-timezone`` the schema expects, or ``None``."""
    from datetime import datetime

    text = _text(value).strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _oscal_token(value: str) -> str:
    """An OSCAL token (an XML NCName): letters, digits, ``.``, ``-`` and ``_``, not starting with a digit."""
    token = re.sub(r"[^\w.\-]", "_", value.strip(), flags=re.UNICODE)
    if not token or not (token[0].isalpha() or token[0] == "_"):
        token = f"_{token}"
    return token


def _oscal_props(*pairs: tuple[str, str], **extra: str) -> list[dict[str, str]]:
    """OSCAL properties, leaving out any with an empty value (the schema allows none)."""
    return [{"name": name, "value": value, **extra} for name, value in pairs if value and value.strip()]


def _oscal_evidence(refs: Any) -> tuple[list[dict[str, Any]], int]:
    """Return the first ten source rows and the total count of references with a source path."""
    from urllib.parse import quote

    evidence: list[dict[str, Any]] = []
    count = 0
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, Mapping) or not (artifact := _text(ref.get("artifact_path")).strip()):
            continue
        count += 1
        if len(evidence) == _EXPORT_EVIDENCE_LIMIT:
            continue
        href = quote(artifact, safe="/")
        pointer = _text(ref.get("json_pointer")).strip()
        if pointer.startswith("/"):
            href = f"{href}#{quote(pointer, safe='/')}"
        resolved = ref.get("resolved")
        props = _oscal_props(
            ("record-key", _text(ref.get("record_key"))),
            ("sha256", _text(ref.get("content_hash"))),
            ("resolved", "true" if resolved is True else "false" if resolved is False else ""),
        )
        row: dict[str, Any] = {
            "href": href,
            "description": markdown_inline(f"{_text(ref.get('artifact_kind'), 'artifact')} {_text(ref.get('record_key'))}"),
        }
        if props:
            row["props"] = props
        evidence.append(row)
    return evidence, count


def render_oscal(
    *,
    findings: list[dict[str, Any]] | None,
    summary: Mapping[str, Any] | None,
    manifest: Mapping[str, Any] | None,
    stable_keys: list[dict[str, Any]] | None = None,
    dispositions: list[str] | None = None,
    withhold_waiver_reason: bool = False,
    notes: Iterable[str] = (),
    tenant_scope: str | None = None,
) -> dict[str, Any]:
    """OSCAL Assessment Results 1.1.2 for the findings of a run.

    ``stable_keys`` (``stable_export_keys``, aligned with ``findings``) name the observation, finding and subject
    UUIDs of a shareable export, whose ids are pseudonymised per run; ``dispositions`` (aligned too) are the waiver
    outcomes worked out on the unredacted rows. Without stable keys the UUIDs are scoped to ``tenant_scope``
    (``export_tenant_scope``), else to the run, because a finding id is the same in every tenant. An accepted risk keeps the documented
    not-satisfied target (the control is still not met) with an ``auditex.status`` property and a remark. OSCAL has no
    third state, so a finding that only records missing evidence (``is_evidence_gap``) has the reason ``other``, an
    ``auditex.assessment`` property of ``not_assessed`` and a remark.

    The collection time is the run manifest's ``created_utc`` (an observation takes the earliest
    ``collected_at`` of its own evidence); only a bundle with no usable ``created_utc`` falls back
    to the export time, and says so in the result's ``auditex.collection_time_basis`` property.
    """
    import uuid as _uuid
    from datetime import datetime, timedelta

    findings_rows = [dict(item) for item in (findings or []) if isinstance(item, Mapping)]
    summary_dict = _mapping(summary)
    manifest_dict = _mapping(manifest)
    platform = _provider_platform(summary_dict, manifest_dict)
    platform_label = _provider_label(platform)

    status, incomplete, coverage_text = _run_coverage(summary_dict, manifest_dict)
    now = datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    collected = _oscal_timestamp(manifest_dict.get("created_utc") or summary_dict.get("created_utc"))
    time_basis = "run_manifest_created_utc" if collected else "export_time"
    collected = collected or now
    # A resumed run ended with its last session, whose length ``duration_seconds`` is.
    ended = (_oscal_timestamp(manifest_dict.get("resumed_utc")) or collected) if time_basis != "export_time" else collected
    duration = manifest_dict.get("duration_seconds")
    if isinstance(duration, (int, float)) and not isinstance(duration, bool) and duration > 0:
        ended = (
            datetime.strptime(ended, "%Y-%m-%dT%H:%M:%SZ") + timedelta(seconds=float(duration))
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    assessment_uuid = _text(manifest_dict.get("run_id") or summary_dict.get("run_id"))
    if not assessment_uuid:
        assessment_uuid = str(_uuid.uuid4())
    uuid_scope = tenant_scope or export_tenant_scope(manifest_dict) or f"run/{assessment_uuid}"

    observations: list[dict[str, Any]] = []
    findings_oscal: list[dict[str, Any]] = []
    for position, finding in enumerate(findings_rows):
        finding_key = _text(finding.get("id")) or _text(finding.get("rule_id"))
        disposition = _disposition_at(finding, position, dispositions)
        stable = stable_keys[position] if stable_keys is not None and position < len(stable_keys) else None
        uuid_name = f"stable/{stable['finding']}" if stable else f"{uuid_scope}/{_text(finding.get('id'))}"
        observation_uuid = str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"{AUDITEX_OSCAL_NS}/observation/{uuid_name}"))
        finding_uuid = str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"{AUDITEX_OSCAL_NS}/finding/{uuid_name}"))
        framework_mappings = finding.get("framework_mappings") if isinstance(finding.get("framework_mappings"), Mapping) else {}
        control_props: list[dict[str, str]] = []
        for framework in sorted(framework_mappings):
            controls = framework_mappings.get(framework)
            if not isinstance(controls, list):
                continue
            for control in sorted({_text(item).strip() for item in controls if _text(item).strip()}):
                control_props.append(
                    {"name": "framework-control", "class": _oscal_token(_text(framework)), "value": control}
                )
        evidence_refs = finding.get("evidence_refs")  # not a list (a number, an object): no evidence times (M18-T03d)
        earliest_evidence = min(
            (stamp for ref in (evidence_refs if isinstance(evidence_refs, list) else [])
             if isinstance(ref, Mapping) and (stamp := _oscal_timestamp(ref.get("collected_at")))),
            default=collected,
        )
        # OSCAL reads titles, descriptions and remarks as Markdown, so tenant text in them is escaped.
        title = (markdown_inline(finding.get("title")) or markdown_inline(finding.get("rule_id"))
                 or markdown_inline(finding.get("id")) or "Auditex finding")
        description = markdown_inline(finding.get("description")) or title
        observation: dict[str, Any] = {
            "uuid": observation_uuid,
            "title": title,
            "description": description,
            "methods": ["EXAMINE"],
            "collected": earliest_evidence,
            "props": _oscal_props(
                ("auditex.finding_id", _text(finding.get("id"))),
                ("auditex.severity", _text(finding.get("severity"))),
                ("auditex.collector", _text(finding.get("collector"))),
                ("auditex.confidence", _text(finding.get("confidence"))),
            ),
        }
        subject_items = [item for item in _affected_values(finding) if _text(item).strip()]
        subject_names = (
            [f"stable/{name}" for name in stable["subjects"]]
            if stable and len(stable["subjects"]) == len(subject_items)
            else [f"{uuid_scope}/{_text(item)}" for item in subject_items]
        )
        subjects = [
            {
                "subject-uuid": str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"{AUDITEX_OSCAL_NS}/subject/{name}")),
                "type": "inventory-item",
                "title": markdown_inline(item),
            }
            for item, name in zip(subject_items, subject_names, strict=True)
        ]
        if subjects:
            observation["subjects"] = subjects
        evidence, evidence_count = _oscal_evidence(evidence_refs)
        if evidence:
            observation["relevant-evidence"] = evidence
        if evidence_count > _EXPORT_EVIDENCE_LIMIT:
            observation["props"].extend(_oscal_props(("auditex.evidence_total", str(evidence_count))))
        observations.append(observation)
        gap = is_evidence_gap(finding)
        finding_entry: dict[str, Any] = {
            "uuid": finding_uuid,
            "title": title,
            "description": description,
            "props": [
                *_oscal_props(
                    ("auditex.finding_id", _text(finding.get("id"))),
                    ("auditex.severity", _text(finding.get("severity"))),
                    ("auditex.rule_id", _text(finding.get("rule_id"))),
                    ("auditex.status", disposition),
                    ("auditex.assessment", "not_assessed" if gap else ""),
                ),
                *control_props,
            ],
            # OSCAL ties a finding to one objective: the Auditex rule. The framework controls the rule
            # maps to are the ``framework-control`` properties above.
            "target": {
                "type": "objective-id",
                "target-id": _oscal_token(_text(finding.get("rule_id")) or finding_key or "auditex"),
                "title": title,
                "status": {"state": "not-satisfied", "reason": "other" if gap else "fail"},
            },
            "related-observations": [{"observation-uuid": observation_uuid}],
        }
        remediation = _text(finding.get("remediation")).strip()
        if remediation:
            finding_entry["remarks"] = markdown_inline(remediation)
        if disposition == "accepted":
            finding_entry["target"]["status"]["remarks"] = (
                f"Accepted risk: {markdown_inline(_waiver_justification(finding, withhold_reason=withhold_waiver_reason))}. "
                + (_NOT_ASSESSED_REMARK if gap else "The control stays not satisfied.")
            )
        elif gap:
            finding_entry["target"]["status"]["remarks"] = _NOT_ASSESSED_REMARK
        findings_oscal.append(finding_entry)

    result: dict[str, Any] = {
        "uuid": str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"{AUDITEX_OSCAL_NS}/result/{assessment_uuid}")),
        "title": "Auditex audit findings",
        "description": " ".join(["Findings produced by Auditex collectors and rules.", *map(markdown_inline, notes)]),
        "start": collected,
        "end": ended,
        "props": [
            *_oscal_props(
                ("auditex.collection_time_basis", time_basis),
                ("auditex.run_status", status or "unknown"),
                ("auditex.coverage_complete", "false" if coverage_text else "true"),
            ),
            *(prop for row in incomplete
              for prop in _oscal_props(("auditex.incomplete_surface", row["surface"]), **{"class": _oscal_token(row["status"])})),
        ],
        # OSCAL Assessment Results 1.1.2 requires ``reviewed-controls``
        # on each result. ``include-all: {}`` is the canonical "all
        # controls in scope" selector: auditex's findings are not
        # scoped per-control at the result level, the framework
        # mappings on each finding handle that.
        "reviewed-controls": {
            "control-selections": [
                {
                    "description": "Controls reviewed by Auditex collectors and rules"
                    + (". Coverage was not complete, so a control without a finding is not shown to be met"
                       if coverage_text else ""),
                    "include-all": {},
                }
            ]
        },
    }
    if remarks := " ".join(filter(None, (coverage_text, _text(summary_dict.get("scope_note"))))):
        result["remarks"] = markdown_inline(remarks)
    if observations:
        result["observations"] = observations
    if findings_oscal:
        result["findings"] = findings_oscal
    return {
        "assessment-results": {
            "uuid": str(_uuid.uuid5(_uuid.NAMESPACE_URL, f"{AUDITEX_OSCAL_NS}/assessment/{assessment_uuid}")),
            "metadata": {
                "title": f"Auditex {platform_label} Assessment Results for {markdown_inline(_text(summary_dict.get('tenant_name'), 'unknown tenant'))}",
                "version": _text(manifest_dict.get("schema_contract_version") or summary_dict.get("schema_version") or "0"),
                "oscal-version": "1.1.2",
                "last-modified": now,
                "props": [{"name": "auditex.platform", "value": platform}],
            },
            "import-ap": {"href": "#auditex-assessment-plan"},
            "results": [result],
        }
    }


def _render_sarif(
    selected_sections: dict[str, Any],
    stable_keys: list[dict[str, Any]] | None = None,
    dispositions: list[str] | None = None,
    withhold_waiver_reason: bool = False,
    notes: Iterable[str] = (),
    run: Mapping[str, Any] | None = None,
) -> str:
    findings = _dict_rows(selected_sections.get("findings"))
    facts = selected_sections if run is None else run  # ``_run_facts``, whichever sections are selected
    return _json(render_sarif(
        findings=findings, summary=_mapping(facts.get("summary")), manifest=_mapping(facts.get("manifest")),
        stable_keys=stable_keys, dispositions=dispositions,
        withhold_waiver_reason=withhold_waiver_reason, notes=notes,
    ))


def _render_oscal(
    selected_sections: dict[str, Any],
    stable_keys: list[dict[str, Any]] | None = None,
    dispositions: list[str] | None = None,
    withhold_waiver_reason: bool = False,
    notes: Iterable[str] = (),
    run: Mapping[str, Any] | None = None,
    tenant_scope: str | None = None,
) -> str:
    findings = _dict_rows(selected_sections.get("findings"))
    facts = selected_sections if run is None else run  # ``_run_facts``, whichever sections are selected
    return _json(render_oscal(
        findings=findings, summary=_mapping(facts.get("summary")), manifest=_mapping(facts.get("manifest")),
        stable_keys=stable_keys, dispositions=dispositions,
        withhold_waiver_reason=withhold_waiver_reason, notes=notes, tenant_scope=tenant_scope,
    ))
