from __future__ import annotations

import csv
import functools
import hashlib
import hmac
import html
import json
import math
import os
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import UTC, date
from io import StringIO
from pathlib import Path
from typing import Any

from azure_tenant_audit.auth_runtime import local_path_argument, local_path_label
from azure_tenant_audit.autopilot import (
    build_basic_license_intelligence,
    completed_collector_count,
    is_evidence_gap,
)
from azure_tenant_audit.breach import report as breach_report
from azure_tenant_audit.bundle_integrity import (
    BUNDLE_HASHES_PATH,
    BUNDLE_HASHES_SCHEMA_VERSION,
    integrity_failed,
    is_post_finalization_output,
    listed_artifact_paths,
    normalize_digest,
)
from azure_tenant_audit.citations import build_citation_summary, dedupe_citations
from azure_tenant_audit.detection_coverage import describe_signal_counts
from azure_tenant_audit.guarded_io import (
    current_context,
    guard_session,
    guarded_operation,
    open_pinned_binary,
)
from azure_tenant_audit.output_redaction import (
    PROFILE_CUSTOMER_PACK,
    PROFILE_EXPLAINER,
    PROFILE_LOCAL,
    PROFILE_SHAREABLE,
    PROFILES,
    PUBLIC_ADDRESSES,
    REASON_CHANGED,
    TEMPORARY_KEY_NOTICE,
    ContextIncompleteError,
    RedactionContext,
    assert_snapshot_stable,
    context_for_run,
    google_customer_id,
    read_normalized_sections,
    redact_output,
    run_path_roots,
    scrub_run_paths,
    settle_citations,
    snapshot_run,
    temporary_key_note,
    unmatched_names_note,
)
from azure_tenant_audit.private_io import (
    harden_tree,
    make_private_dirs,
    write_private_bytes,
    write_private_text,
)
from azure_tenant_audit.run_files import (
    UnsafeRunFileError,
    hash_run_file,
    read_run_file,
)
from azure_tenant_audit.tenant_identity import canonical_tenant_uuid
from azure_tenant_audit.waivers import (
    accepted_risk_summary,
    has_expired_waiver,
    has_matching_waiver,
    is_accepted_status,
    waiver_expiry,
)

from . import report_tokens
from .google_workspace.customer_id import legacy_google_customer_ids
from .run_bundle import RunBundle, summarize_recomputed_validation

FORMAT_EXTENSIONS = {
    "json": ".json",
    "md": ".md",
    "csv": ".csv",
    "html": ".html",
    "sarif": ".sarif.json",
    "oscal": ".oscal.json",
}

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


class BundleIntegrityError(RuntimeError):
    """A customer pack was requested for a bundle that changed since it was finalized, no longer validates or has a hash
    manifest that a customer may not see as it is.

    ``integrity`` is the hash check; ``validation`` is the recomputed validation (empty when it passed).
    """

    def __init__(self, message: str, integrity: Mapping[str, Any], validation: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.integrity = dict(integrity)
        self.validation = dict(validation or {})


class PackOutputError(RuntimeError):
    """A customer pack was requested into a directory that already holds something that is not a pack."""


AUDITEX_SARIF_TOOL_URI = "https://github.com/magrathean-uk/auditex"
AUDITEX_OSCAL_NS = "https://magrathean.uk/auditex/oscal"

# Legal review C1: the fixed scope line every report, customer pack README, handoff and explorer page carries.
REPORT_DISCLAIMER = (
    "This report is evidence from an automated, read-only audit run on the date shown. It is not a certificate, an "
    "assurance opinion or legal advice, and it covers only what the run could read. Coverage gaps are listed and are "
    "part of the result."
)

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
# Severity ordering used for deterministic CSV row sort (highest first).
# Anything outside this set sorts after ``info`` to keep the order stable.
_SEVERITY_RANK: Mapping[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}


def _read_json(path: Path | None, fallback: Any, *, root: Path | None = None) -> Any:
    if path is None:
        return fallback
    base = root if root is not None else path.parent
    try:
        relative = path.relative_to(base)
    except ValueError:
        relative = None
    if relative is None:
        raise UnsafeRunFileError("run-file", reason="outside") from None
    try:
        data = read_run_file(base, relative)
    except UnsafeRunFileError:
        raise
    except (FileNotFoundError, OSError):
        return fallback
    invalid = False
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        invalid = True
    if invalid:
        raise UnsafeRunFileError("run-file") from None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return fallback


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


# What a report says for a value the run never recorded.
DATA_NOT_RECORDED = "not recorded in this bundle"


def _provider_platform(summary: Mapping[str, Any], manifest: Mapping[str, Any]) -> str:
    platform = _text(manifest.get("platform") or summary.get("platform") or "m365").strip()
    return platform or "m365"


def _provider_label(platform: str) -> str:
    labels = {
        "m365": "Microsoft 365",
        "microsoft_365": "Microsoft 365",
        "entra": "Microsoft 365",
        "google_workspace": "Google Workspace",
    }
    return labels.get(platform, platform.replace("_", " ").title())


_TRANSPORT_BASIS = "transport_audit_log"
_DECLARED_BASIS = "coverage_ledger_only"
_REPLAY_BASIS = "offline_replay"


def _observation_basis(safety: Mapping[str, Any]) -> str:
    """``transport_audit_log`` when the safety flags were re-derived from the run's audit log, ``offline_replay``
    when the run replayed a saved sample (no tenant, so nothing was observed), else the declared basis."""
    basis = str(safety.get("observation_basis") or "")
    return basis if basis in {_TRANSPORT_BASIS, _REPLAY_BASIS} else _DECLARED_BASIS


def _replay_text(safety: Mapping[str, Any]) -> str:
    """What an offline replay says about itself: where the evidence came from and that no tenant was contacted."""
    # The sample's file name is operator input printed into Markdown (README, handoff, ledger): escaped (R064).
    source = markdown_inline(_text(safety.get("replay_source")))
    origin = f"replayed from {source}" if source else "replayed from an offline sample file"
    return f"{origin}, no tenant contact"


def _flag_text(value: Any, basis: str, safety: Mapping[str, Any] | None = None) -> str:
    """A safety flag with what it rests on, so a declaration or a replay never reads as an observed fact."""
    if basis == _TRANSPORT_BASIS:
        qualifier = "observed in the transport audit log"
    elif basis == _REPLAY_BASIS:
        qualifier = _replay_text(safety or {})
    else:
        qualifier = "declared, not observed"
    return f"{_markdown_cell(value)} ({qualifier})"


def _basis_text(basis: str, safety: Mapping[str, Any] | None = None) -> str:
    if basis == _TRANSPORT_BASIS:
        return (
            "transport_audit_log: Graph requests and tenant commands only. DNS, exposure, Power Platform and Power BI "
            "lookups are outside the ledger."
        )
    if basis == _REPLAY_BASIS:
        return (
            f"offline_replay: the evidence was {_replay_text(safety or {})}. No transport ledger observed any "
            "call, so the flags describe the replay and say nothing about how a tenant was read."
        )
    return (
        "coverage_ledger_only: the flags rest on declared collector rows and scopes. No transport ledger "
        "observed these calls."
    )


def _safety_lines(safety: Mapping[str, Any]) -> list[str]:
    basis = _observation_basis(safety)
    return [
        f"- Read-only: {_flag_text(safety.get('read_only'), basis, safety)}",
        f"- No content reads: {_flag_text(safety.get('no_content_reads'), basis, safety)}",
        f"- Observation basis: {_basis_text(basis, safety)}",
        *[f"- {notice}" for notice in safety.get("collection_notices") or []],
    ]


def _scope_risk_limitation(
    *,
    platform: str,
    scope_risk: str | None,
    write_capable_scopes: list[str],
    safety: Mapping[str, Any] | None = None,
    read_only: bool | None = None,
    no_content_reads: bool | None = None,
) -> dict[str, Any] | None:
    if not scope_risk:
        return None
    provider = _provider_label(platform)
    basis = _observation_basis(safety or {})
    if scope_risk == "write_capable_scope_present":
        subject = f"{provider} auth included write-capable scopes."
        closing = "reviewers should treat the scope set as a higher-trust limitation."
    elif scope_risk == "content_capable_scope_present":
        example = "Drive readonly" if platform == "google_workspace" else "Sites.Read.All or Group.Read.All"
        subject = f"{provider} auth included scopes that can read content (for example {example})" + (
            "." if no_content_reads is False else "; Auditex uses metadata and list endpoints only."
        )
        closing = "reviewers should confirm the scope set matches the intended audit surface."
    else:
        subject = f"{provider} read settings can require broad scopes."
        closing = "reviewers should confirm the scope set matches the intended audit surface."
    if no_content_reads is False:
        observation = (
            "The recorded safety flags show a request that reads content"
            + (" and say the run was not read-only" if read_only is False else "")
            + ", so do not rely on the statement that no content is read;"
        )
    elif read_only is False:
        observation = "The recorded safety flags say the run was not read-only, so do not rely on read-only behaviour;"
    elif basis == _REPLAY_BASIS:
        observation = (
            f"The evidence was {_replay_text(safety or {})}, so nothing was observed about calls to a tenant "
            "and the scope set describes the replayed sample;"
        )
    elif basis == _TRANSPORT_BASIS:
        observation = (
            "The transport audit log recorded no write, refused or content-reading Graph request or tenant command "
            "(DNS, exposure, Power Platform and Power BI lookups are outside it);"
        )
    else:
        observation = (
            "Whether Auditex stayed read-only was not observed for this run (only declared collector rows and "
            "scopes exist);"
        )
    limitation = {
        "surface": "scope_risk",
        "status": scope_risk,
        "message": f"{subject} {observation} {closing}",
        "observation_basis": basis,
    }
    if write_capable_scopes:
        limitation["write_capable_scopes"] = write_capable_scopes
    return limitation


def _permission_limitation(permissions_payload: Mapping[str, Any]) -> dict[str, Any] | None:
    missing_permissions = [str(item) for item in permissions_payload.get("missing_permissions") or [] if str(item)]
    if not missing_permissions:
        return None
    affected_collectors = [
        str(row.get("collector"))
        for row in _dict_rows(permissions_payload.get("collectors"))
        if row.get("collector") and [str(item) for item in row.get("missing_permissions") or [] if str(item)]
    ]
    collector_text = ", ".join(sorted(set(affected_collectors))) or "unknown collectors"
    permission_text = ", ".join(missing_permissions)
    return {
        "surface": "permissions",
        "status": "missing_permissions",
        "message": f"Missing permissions affect {collector_text}: {permission_text}.",
        "collectors": sorted(set(affected_collectors)),
        "missing_permissions": missing_permissions,
    }


def _blocked_collectors_limitation(blockers: list[dict[str, Any]]) -> dict[str, Any] | None:
    blocked_collectors = [str(row.get("collector") or row.get("id")) for row in blockers if str(row.get("collector") or row.get("id"))]
    if not blocked_collectors:
        return None
    return {
        "surface": "blocked_collectors",
        "status": "blocked",
        "message": f"Blocked collectors require reviewer attention: {', '.join(sorted(set(blocked_collectors)))}.",
        "collectors": sorted(set(blocked_collectors)),
    }


def _collector_issue_limitations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    limitations: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "")
        if not rule_id.endswith("collector_issue"):
            continue
        collector = str(finding.get("collector") or "unknown")
        finding_id = str(finding.get("id") or "")
        returned_value = finding.get("returned_value")
        message = str(finding.get("description") or "Collector evidence is incomplete for this surface.")
        limitation = {
            "surface": "collector_issue",
            "status": "evidence_incomplete",
            "collector": collector,
            "finding_id": finding_id,
            "message": message,
        }
        if isinstance(returned_value, Mapping):
            if returned_value.get("surface"):
                limitation["subsurface"] = returned_value.get("surface")
            if returned_value.get("error_class"):
                limitation["error_class"] = returned_value.get("error_class")
        limitations.append(limitation)
    return limitations


def _citation(
    artifact_path: str,
    *,
    reason: str,
    record_key: str | None = None,
    json_pointer: str | None = None,
) -> dict[str, Any]:
    payload = {"artifact_path": artifact_path, "reason": reason}
    if record_key:
        payload["record_key"] = record_key
    if json_pointer:
        payload["json_pointer"] = json_pointer
    return payload


def _dedupe_citations(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return dedupe_citations(rows)


def _finite(value: Any) -> Any:
    """``value`` with every NaN or infinite float as ``None``: such a number read from a tampered bundle is unknown, and
    JSON, SARIF and OSCAL output stays strict JSON (M18-T03d)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(item) for item in value]
    return value


def _json(value: Any) -> str:
    return json.dumps(_finite(value), indent=2, sort_keys=True, ensure_ascii=False, default=str, allow_nan=False)


def _relative_source(path: Path, run_path: Path) -> str:
    try:
        return str(path.relative_to(run_path))
    except ValueError:
        return str(path)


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
            citations.append(_citation(_relative_source(summary_path, run_path), reason="Top-level run summary for this preview."))
        else:
            missing.append("summary.json")

    report_pack_path, report_pack_payload = bundle.report_pack()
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
            citations.append(_citation(_relative_source(report_pack_path, run_path), reason="Report pack sections used in this preview."))
        else:
            missing.append("reports/report-pack.json")

    if "policy_explanations" in selected_sections:
        citations.append(_citation("model_assessment.json", reason="Validated policy explanations used in this preview."))
    if "local_answer" in selected_sections:
        citations.append(_citation("local_answer.json", reason="Local answer re-checked against the run's rule assessment."))

    findings_path, _ = bundle.findings()
    if "findings" in selected_sections:
        if findings_path is not None:
            citations.append(_citation(_relative_source(findings_path, run_path), reason="Finding register used in this preview."))
        elif report_pack_path is None:
            missing.append("findings/findings.json")

    action_plan_path, _ = bundle.action_plan()
    if "action_plan" in selected_sections:
        if action_plan_path is not None:
            citations.append(_citation(_relative_source(action_plan_path, run_path), reason="Action-plan rows used in this preview."))
        elif report_pack_path is None:
            missing.append("reports/action-plan.json")

    api_inventory_path, _ = bundle.api_inventory()
    if "api_inventory" in selected_sections:
        if api_inventory_path is not None:
            citations.append(_citation(_relative_source(api_inventory_path, run_path), reason="API inventory used in this preview."))
        else:
            missing.append("api-inventory.json")

    blockers_path, _ = bundle.blockers()
    if "blockers" in selected_sections:
        if blockers_path is not None:
            citations.append(_citation(_relative_source(blockers_path, run_path), reason="Blocker rows used in this preview."))
        else:
            missing.append("blockers/blockers.json")

    if "normalized" in selected_sections:
        normalized_dir = run_path / "normalized"
        normalized_paths = sorted(normalized_dir.glob("*.json"), key=lambda item: item.name) if normalized_dir.is_dir() else []
        if normalized_paths:
            citations.extend(
                _citation(_relative_source(path, run_path), reason="Normalized evidence section used in this preview.")
                for path in normalized_paths
            )
        else:
            missing.append("normalized/*.json")

    return _dedupe_citations(citations), sorted(set(missing))


def load_report_bundle(run_dir: str | Path, *, shareable: bool = False, evidence: bool = True) -> dict[str, Any]:
    """The sections of a run's report. Without ``evidence`` the ``normalized`` section holds only ``_SAMPLES_ONLY``:
    the records of a large tenant are for a report that prints them."""
    run_path = Path(run_dir)
    only = None if evidence else _SAMPLES_ONLY
    bundle = RunBundle(run_path)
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
    sections = {
        "summary": summary,
        "findings": bundle.finding_rows(),
        "proof_table": bundle.proof_table_rows(),
        "action_plan": bundle.action_plan_rows(),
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
    bundle = {"run_dir": str(run_path), "manifest": manifest, "summary_json": fallback_summary, "sections": sections,
              "unjudged_policies": unjudged, "unreadable_normalized": unreadable,
              "integrity": _pack_safe({key: integrity[key] for key in ("status", "summary")}, run_path)}
    if heading is not None:
        # The section's heading, outside the sections: chosen from the validated baseline here, before any redaction.
        # The JSON report repeats only its list of policies without an explanation.
        bundle["policy_explanations"] = heading
    return bundle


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
            [_citation(_relative_source(report_pack_path, run_path), reason="Report-pack summary and evidence paths analyzed for this run.")]
            if report_pack_path is not None
            else []
        )
        + (
            [_citation(_relative_source(findings_path, run_path), reason="Finding register analyzed for this run.")]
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


def _replay_source_file(bundle: RunBundle, inventory: Mapping[str, Any] | None = None) -> str | None:
    """The sample file name an offline run was replayed from (``""`` when the run was a replay but it is not recorded).

    ``None`` for a run that was not a replay. Taken from ``run-manifest.json`` (``replay_source``), then the
    ledger's safety block, then the audit log's ``run.started`` event, so a bundle written before the manifest
    recorded it still says what it was replayed from.
    """
    manifest = bundle.manifest()
    source = _mapping(manifest.get("replay_source"))
    if _text(manifest.get("mode")) != "offline" and not source:
        return None
    name = _text(source.get("file")) or _text(_mapping(_mapping(inventory).get("safety")).get("replay_source"))
    if not name:
        from azure_tenant_audit.api_inventory import read_audit_events

        for event in read_audit_events(bundle.path("audit-log.jsonl"), run_dir=bundle.run_dir):
            if event.get("event") == "run.started":
                name = Path(_text(_mapping(event.get("details")).get("sample"))).name
                break
    return Path(name).name if name else ""


def api_call_inventory(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    path, payload = bundle.api_inventory()
    unreadable = bundle.unreadable(path, dict)
    if unreadable:
        path = None
    inventory = _mapping(payload)
    replay_file = _replay_source_file(bundle, inventory)
    if replay_file is not None and inventory:
        # A replay has no tenant traffic: whatever basis an older bundle recorded, it never counts as observed.
        inventory = {
            **inventory,
            "safety": {**_mapping(inventory.get("safety")), "observation_basis": _REPLAY_BASIS, "replay_source": replay_file},
        }
    citations = (
        [_citation(_relative_source(path, run_path), reason="API call ledger for this completed run.")]
        if path is not None
        else []
    )
    return {
        "run_dir": str(run_path),
        "api_inventory_path": str(path if path is not None else bundle.path(unreadable or "api-inventory.json")),
        "present": path is not None,
        "evidence_missing": path is None,
        **({"unreadable_artifacts": [unreadable]} if unreadable else {}),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        **inventory,
    }


def permissions_ledger(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    api = api_call_inventory(run_path)
    audit_plan_path, audit_plan_payload = bundle.audit_plan()
    unreadable_plan = bundle.unreadable(audit_plan_path, dict)
    if unreadable_plan:
        audit_plan_path = None
    unreadable = [*(api.get("unreadable_artifacts") or []), *([unreadable_plan] if unreadable_plan else [])]
    audit_plan = _mapping(audit_plan_payload)
    declared = {
        _text(row.get("collector")): row
        for row in _dict_rows(api.get("declared_collectors"))
        if _text(row.get("collector"))
    }
    gates = {
        _text(row.get("collector")): row
        for row in _dict_rows(audit_plan.get("evidence_gates"))
        if _text(row.get("collector"))
    }
    collectors = sorted(set(declared) | set(gates))
    rows: list[dict[str, Any]] = []
    required_permissions: set[str] = set()
    missing_permissions: set[str] = set()
    for collector in collectors:
        declaration = declared.get(collector, {})
        gate = gates.get(collector, {})
        required = [str(item) for item in (gate.get("required_permissions") or declaration.get("required_permissions") or []) if str(item)]
        observed = [str(item) for item in declaration.get("observed_permissions") or gate.get("observed_permissions") or [] if str(item)]
        missing = [str(item) for item in (gate.get("missing_permissions") or declaration.get("missing_permissions") or []) if str(item)]
        required_permissions.update(required)
        missing_permissions.update(missing)
        rows.append(
            {
                "collector": collector,
                "description": declaration.get("description"),
                "status": gate.get("status") or declaration.get("status"),
                "reason": gate.get("reason") or declaration.get("reason"),
                "required_permissions": required,
                "observed_permissions": observed,
                "missing_permissions": missing,
                # A required permission is only a declaration. It was checked where the run recorded what the token held,
                # named what was missing, or proved the scopes with a read.
                "permissions_checked": bool(observed or missing or declaration.get("status") == "supported_exact_scope"),
                "minimum_role_hints": [str(item) for item in declaration.get("minimum_role_hints") or [] if str(item)],
                "tool_requirements": [str(item) for item in declaration.get("tool_requirements") or [] if str(item)],
                "observed_call_count": declaration.get("observed_call_count", 0),
                "blocker_kind": gate.get("blocker_kind"),
                "blocker_reason": gate.get("blocker_reason"),
                "next_step": gate.get("next_step"),
            }
        )
    citations = _dedupe_citations(
        (
            [_citation(_relative_source(Path(api["api_inventory_path"]), run_path), reason="Declared collector permissions for this run.")]
            if api.get("present")
            else []
        )
        + (
            [_citation(_relative_source(audit_plan_path, run_path), reason="Evidence gate and missing-permission plan.")]
            if audit_plan_path is not None
            else []
        )
    )
    return {
        "run_dir": str(run_path),
        "platform": api.get("platform") or audit_plan.get("platform") or bundle.metadata().get("platform"),
        "api_inventory_path": api.get("api_inventory_path"),
        "audit_plan_path": str(audit_plan_path if audit_plan_path is not None else bundle.path(unreadable_plan or "audit-plan.json")),
        "evidence_missing": not api.get("present") or audit_plan_path is None,
        **({"unreadable_artifacts": unreadable} if unreadable else {}),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "counts": {
            "collectors": len(rows),
            "required_permissions": len(required_permissions),
            "missing_permissions": len(missing_permissions),
            "collectors_with_missing_permissions": sum(1 for row in rows if row["missing_permissions"]),
            "collectors_with_unchecked_permissions": sum(
                1 for row in rows if row["required_permissions"] and not row["permissions_checked"]),
        },
        "required_permissions": sorted(required_permissions),
        "missing_permissions": sorted(missing_permissions),
        "collectors": rows,
    }


def _proof_rows_by_rule(rows: list[dict[str, Any]], findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Each shipped rule's proof rows and highest severity, in rule id order, and the rows no shipped rule names.

    A row joins the finding whose id is exactly its finding id (no stripping or other normalisation, so two distinct
    ids never join). When a finding matches, the finding's rule id and severity are used and the row's saved fields
    are ignored; the saved fields count only for a row no finding matches (a legacy table has none, so its row is
    unattributed). A rule id is listed only when it is exactly one Auditex ships (``rules.shipped_rule_ids``), so the
    list is bounded by the catalogue and never carries text from a saved bundle; any other id is counted in
    ``proof_rows_unrecognised_rule`` and a row with no rule id in ``proof_rows_unattributed``. A severity outside
    ``_SEVERITY_RANK`` never becomes ``max_severity``: it is counted in the rule's ``unrecognised_severity_rows``
    (review of red-team round 3, F-E1; check of 7642bb55, items 3 and 5)."""
    from .rules import shipped_rule_ids

    catalogue = shipped_rule_ids()
    by_finding: dict[str, dict[str, Any]] = {}
    for finding in findings:
        finding_id = _text(finding.get("id"))
        if finding_id.strip():
            by_finding.setdefault(finding_id, finding)
    by_rule: dict[str, dict[str, Any]] = {}
    other = {"proof_rows_unattributed": 0, "proof_rows_unrecognised_rule": 0}
    for row in rows:
        finding = by_finding.get(_text(row.get("finding_id") or row.get("id")))
        source = finding if finding is not None else row
        rule_id = _text(source.get("rule_id"))
        if not rule_id.strip():
            other["proof_rows_unattributed"] += 1
            continue
        if rule_id not in catalogue:
            other["proof_rows_unrecognised_rule"] += 1
            continue
        severity = _text(source.get("severity")).strip().lower()
        entry = by_rule.setdefault(rule_id, {"rule_id": rule_id, "rows": 0, "max_severity": None})
        entry["rows"] += 1
        if severity not in _SEVERITY_RANK:
            entry["unrecognised_severity_rows"] = entry.get("unrecognised_severity_rows", 0) + 1
        elif entry["max_severity"] is None or _SEVERITY_RANK[severity] < _SEVERITY_RANK[entry["max_severity"]]:
            entry["max_severity"] = severity
    return [by_rule[rule_id] for rule_id in sorted(by_rule)], other


def proof_table(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    path, report_pack_payload = bundle.report_pack()
    report_pack = _mapping(report_pack_payload)
    rows = bundle.proof_table_rows()
    findings = bundle.finding_rows()
    by_rule, outside_catalogue = _proof_rows_by_rule(rows, findings)
    counts: dict[str, Any] = {
        "findings": len(findings),
        "proof_rows": len(rows),
        # ``proof_rows`` and the status counts are over every rule in the run; ``proof_rows_by_rule`` gives each
        # rule's own (red-team round 3, F-E1: a client read the run-wide total as one rule's row count). The
        # breakdown is its own top-level list, not part of ``counts``: the response budget pages it like any list,
        # so it can never push ``counts`` off a page.
        "proof_rows_scope": "all_rules",
        "rules_with_proof_rows": len(by_rule),
        **outside_catalogue,
    }
    # Saved status strings are counted in their own mapping of the known statuses only, so a saved value that names
    # a product counter (``rules_with_proof_rows`` and the like) can never move it (check of 7642bb55, new high).
    status_counts = {"supported": 0, "missing_evidence": 0, "unsupported": 0}
    unsupported_claims: list[str] = []
    for row in rows:
        status = _text(row.get("proof_status"), "unsupported") or "unsupported"
        if status in status_counts:
            status_counts[status] += 1
        finding_id = _text(row.get("finding_id") or row.get("id"))
        if status != "supported" and finding_id:
            unsupported_claims.append(finding_id)
    counts.update(status_counts)
    citations = (
        [_citation(_relative_source(path, run_path), reason="Proof table source for finding-to-evidence mapping.")]
        if path is not None
        else []
    )
    for row in rows:
        artifact_path = _text(row.get("artifact_path")).strip()
        if not artifact_path:
            continue
        citations.append(
            _citation(
                artifact_path,
                reason="Artifact referenced by proof row.",
                record_key=_text(row.get("record_key")).strip() or None,
                json_pointer=_text(row.get("json_pointer")).strip() or None,
            )
        )
    citations = _dedupe_citations(citations)
    return {
        "run_dir": str(run_path),
        "report_pack_path": str(path) if path is not None else str(bundle.path("reports/report-pack.json")),
        "present": path is not None,
        "evidence_missing": path is None or not rows,
        "findings_source": bundle.finding_source_state(),
        "summary": bundle.report_summary(),
        "counts": counts,
        "proof_rows_by_rule": by_rule,
        "unsupported_claims": sorted(set(unsupported_claims)),
        "evidence_paths": [str(item) for item in report_pack.get("evidence_paths") or [] if str(item)],
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "proof_table": rows,
    }


def _sha256_file(path: Path, *, root: Path | None = None) -> str | None:
    base = root if root is not None else path.parent
    try:
        relative = path.relative_to(base)
    except ValueError:
        relative = None
    if relative is None or ".." in relative.parts:
        raise UnsafeRunFileError("run-file", reason="outside") from None
    try:
        digest = hashlib.sha256()
        with guard_session() as context, open_pinned_binary(path, field="run-file", context=context) as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        return digest.hexdigest()
    except UnsafeRunFileError:
        raise
    except OSError:
        return None


def _artifact_row(run_path: Path, relative: str, purpose: str, *, customer_safe: bool = True) -> dict[str, Any]:
    path = run_path / relative
    try:
        digest = hash_run_file(run_path, relative)[0]
        present = True
    except FileNotFoundError:
        digest = None
        present = False
    except UnsafeRunFileError:
        digest = None
        present = False
        customer_safe = False
    except OSError:
        digest = None
        present = path.exists()
    return {
        "path": relative,
        "present": present,
        "purpose": purpose,
        "customer_safe": customer_safe,
        "sha256": digest,
    }


def _check_text(value: Any, *, passed: str = "passed", failed: str = "failed") -> str:
    """One check as recorded, failed or unavailable: a missing result is never shown as a pass or a zero."""
    if value is True:
        return passed
    if value is False:
        return failed
    return "unavailable (not recorded)"


def _validation_line(summary: Mapping[str, Any]) -> str:
    status = _text(summary.get("status"), "unavailable")
    if status == "unavailable" or not summary:
        return "unavailable (no validation result recorded; the run's completion says nothing about it)"
    return f"{_markdown_cell(status)} / {_markdown_cell(summary.get('issue_count'))} issues"


def _integrity_line(integrity: Mapping[str, Any]) -> str:
    """The run integrity check, naming the manifest of hashes it rests on and the files that manifest covers."""
    status = _text(integrity.get("status"), "unavailable")
    if status == "absent":
        return "unavailable (no bundle-hashes.json, the run manifest of hashes, was recorded for this run)"
    checked = integrity.get("checked_count")
    covered = f"{checked} artifact(s) listed in it" if _is_count(checked) else "coverage not recorded"
    text = f"{status} against bundle-hashes.json, the run manifest of hashes ({covered})"
    unlisted = integrity.get("unlisted_count")
    if _is_count(unlisted) and unlisted:
        text += f"; {unlisted} file(s) in the run are not covered by it"
    return text


def _validation_summary(validation: Mapping[str, Any], *, path: str) -> dict[str, Any]:
    valid = validation.get("valid") if isinstance(validation, Mapping) else None
    issue_count = int(validation.get("issue_count") or 0) if isinstance(validation, Mapping) else 0
    error_count = int(validation.get("error_count") or 0) if isinstance(validation, Mapping) else 0
    warning_count = int(validation.get("warning_count") or 0) if isinstance(validation, Mapping) else 0
    status = "pass"
    if valid is False or error_count:
        status = "fail"
    elif warning_count or issue_count:
        status = "warn"
    elif not isinstance(valid, bool):
        # No recorded verdict is not a pass: the validation result is unavailable.
        status = "unavailable"
    return {
        "status": status,
        "valid": valid,
        "issue_count": issue_count,
        "error_count": error_count,
        "warning_count": warning_count,
        "path": path,
    }


def _reviewer_summary(
    *,
    report_pack: Mapping[str, Any],
    proof_rows: list[dict[str, Any]],
    limitations: list[dict[str, Any]],
    blockers: list[dict[str, Any]],
    unsupported_claims: list[str],
    stale_accepted: list[dict[str, Any]],
) -> dict[str, Any]:
    reviewer_index = _mapping(report_pack.get("reviewer_index"))
    start_here = _dict_rows(reviewer_index.get("start_here"))
    if not start_here:
        start_here = [
            {
                "section": "handoff",
                "artifact_path": "handoff.json",
                "reason": "Start with overall handoff status, safety, contract, and review commands.",
            },
            {
                "section": "executive_summary",
                "artifact_path": "reports/report-pack.json",
                "reason": "Review top findings and overall posture before drilling into proof.",
            },
            {
                "section": "proof_table",
                "artifact_path": "reports/report-pack.json",
                "reason": "Verify important claims against exact artifacts and record keys.",
            },
            {
                "section": "validation",
                "artifact_path": "validation.json",
                "reason": "Confirm contract validation result before customer handoff.",
            },
        ]
    prove_this = _dict_rows(reviewer_index.get("prove_this"))
    if not prove_this:
        seen: set[str] = set()
        prove_this = []
        for row in proof_rows:
            finding_id = str(row.get("finding_id") or row.get("id") or "").strip()
            if not finding_id or finding_id in seen:
                continue
            seen.add(finding_id)
            prove_this.append(
                {
                    "finding_id": finding_id,
                    "severity": row.get("severity"),
                    "proof_status": row.get("proof_status"),
                    "artifact_path": row.get("artifact_path"),
                    "record_key": row.get("record_key"),
                    "json_pointer": row.get("json_pointer"),
                }
            )
            if len(prove_this) >= 5:
                break
    # The report pack knows the limits of the collection. What the handoff itself found (a changed file, a failed
    # validation, a missing permission) is newer and is added to them.
    known_limits = _dict_rows(reviewer_index.get("known_limits"))
    for row in limitations:
        limit = {key: row.get(key) for key in ("surface", "status", "message")}
        if not any(all(known.get(key) == value for key, value in limit.items()) for known in known_limits):
            known_limits.append(limit)
    if blockers:
        known_limits.append(
            {
                "surface": "collection",
                "status": "blocked",
                "message": f"{len(blockers)} collector blocker(s) need reviewer attention.",
            }
        )
    if unsupported_claims:
        known_limits.append(
            {
                "surface": "proof",
                "status": "unsupported_claim",
                "message": "Some findings are not fully supported by proof rows yet.",
                "finding_ids": unsupported_claims,
            }
        )
    if stale_accepted:
        known_limits.append(
            {
                "surface": "accepted_risk",
                "status": "stale",
                "message": "One or more accepted risks have expired and need renewed review.",
                "finding_ids": [row.get("id") for row in stale_accepted if row.get("id")],
            }
        )
    return {
        "counts": {
            "start_here": len(start_here),
            "prove_this": len(prove_this),
            "known_limits": len(known_limits),
        },
        "start_here": start_here,
        "prove_this": prove_this,
        "known_limits": known_limits,
    }


def _integrity_summary(result: Mapping[str, Any]) -> dict[str, Any]:
    """The hash check as the handoff and the customer pack carry it."""
    status = str(result.get("status") or "absent")
    modified = [str(row.get("path")) for row in result.get("modified") or [] if isinstance(row, Mapping)]
    missing = [str(item) for item in result.get("missing") or []]
    symlinks = [str(item) for item in result.get("symlinks") or []]
    unexpected = [str(item) for item in result.get("unexpected") or []]
    if status == "verified":
        text = f"{result.get('checked_count')} artifact(s) match the hashes recorded when the run was finalized."
    elif status == "mismatch":
        sentences = []
        if result.get("modified_count") or result.get("missing_count") or not (symlinks or unexpected):
            sentences.append(
                f"{result.get('modified_count')} artifact(s) changed and {result.get('missing_count')} are missing "
                "since the run was finalized."
            )
        if result.get("symlink_count"):
            sentences.append(f"{result.get('symlink_count')} symbolic link(s) sit in the run; links are never followed or trusted.")
        if result.get("unexpected_count"):
            sentences.append(
                f"{result.get('unexpected_count')} file(s) that the hash manifest does not list sit at paths the product reads."
            )
        text = " ".join(sentences)
    elif status == "invalid":
        text = str(result.get("message") or "The bundle hash manifest cannot be read.")
    else:
        text = "No bundle hash manifest: this run was finalized before one was written, so its artifacts cannot be checked."
    return {
        "status": status,
        "summary": text,
        "path": result.get("path"),
        "algorithm": result.get("algorithm"),
        "checked_count": result.get("checked_count"),
        "modified_count": result.get("modified_count"),
        "missing_count": result.get("missing_count"),
        "unlisted_count": result.get("unlisted_count"),
        "symlink_count": result.get("symlink_count"),
        "unexpected_count": result.get("unexpected_count"),
        "manifest_missing": bool(result.get("manifest_missing")),
        "modified_paths": modified,
        "missing_paths": missing,
        "unlisted_paths": [str(item) for item in result.get("unlisted") or []],
        "symlink_paths": symlinks,
        "unexpected_paths": unexpected,
        "manifest_sha256": result.get("manifest_sha256"),
    }


_RUN_STATUS_SURFACE = "run_status"


def _handoff_run_status(payload: Mapping[str, Any]) -> str:
    """The run status a handoff payload carries: its run status limitation, or ``ok`` when its limitations name none."""
    if "limitations" not in payload:
        return DATA_NOT_RECORDED
    for row in _dict_rows(payload.get("limitations")):
        if row.get("surface") == _RUN_STATUS_SURFACE:
            return _text(row.get("status"), DATA_NOT_RECORDED)
    return "ok"


def enterprise_handoff(run_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    manifest = bundle.manifest()
    summary = bundle.report_summary()
    metadata = bundle.metadata()
    validation_path, validation_payload = bundle.validation()
    validation = _mapping(validation_payload)
    data_handling_path, data_handling_payload = bundle.data_handling()
    data_handling = _mapping(data_handling_payload)
    api = api_call_inventory(run_path)
    proof = proof_table(run_path)
    live_readiness_path, live_readiness_payload = bundle.live_readiness()
    live_readiness = _mapping(live_readiness_payload)
    audit_plan_path, audit_plan_payload = bundle.audit_plan()
    audit_plan = _mapping(audit_plan_payload)
    permissions = permissions_ledger(run_path)
    report_pack_path, report_pack_payload = bundle.report_pack()
    report_pack = _mapping(report_pack_payload)
    blockers = bundle.blocker_rows()
    accepted_risks = accepted_risk_summary(bundle.finding_rows())
    coverage_gaps = _dict_rows(summary.get("coverage_gaps")) or _dict_rows(metadata.get("coverage_gaps"))
    api_safety = _mapping(api.get("safety"))
    proof_counts = _mapping(proof.get("counts"))
    scope_risk = str(data_handling.get("scope_risk") or api_safety.get("scope_risk") or "").strip() or None
    write_capable_scopes = [
        str(item)
        for item in (data_handling.get("write_capable_scopes") or api_safety.get("write_capable_scopes") or [])
        if str(item)
    ]
    read_only = data_handling.get("read_only") is not False and api_safety.get("read_only") is not False
    no_content_reads = data_handling.get("content_reads") is not True and api_safety.get("no_content_reads") is not False
    limitations = [dict(item) for item in coverage_gaps if isinstance(item, dict)]
    scope_risk_limitation = _scope_risk_limitation(
        platform=_provider_platform(summary, manifest),
        scope_risk=scope_risk,
        write_capable_scopes=write_capable_scopes,
        safety=api_safety,
        read_only=read_only,
        no_content_reads=no_content_reads,
    )
    if scope_risk_limitation:
        limitations.append(scope_risk_limitation)
    permission_limitation = _permission_limitation(permissions)
    if permission_limitation:
        limitations.append(permission_limitation)
    blocked_collectors_limitation = _blocked_collectors_limitation(blockers)
    if blocked_collectors_limitation:
        limitations.append(blocked_collectors_limitation)
    limitations.extend(_collector_issue_limitations(bundle.finding_rows()))
    run_status = _text(summary.get("overall_status") or manifest.get("overall_status")).strip()
    if run_status != "ok":
        # The run status is a check of its own: a run can be partial without a recorded gap or blocker.
        notice = _text(summary.get("partial_workload_notice")).strip()
        limitations.append(
            {
                "surface": _RUN_STATUS_SURFACE,
                "status": run_status or DATA_NOT_RECORDED,
                "message": (
                    (f"The run status is {run_status}: the run does not hold all the evidence it was meant to collect."
                     if run_status else "The run status is not recorded, so nothing shows that the run was complete.")
                    + (f" {notice}" if notice else "")
                ),
            }
        )

    integrity = _integrity_summary(bundle.integrity())
    if integrity_failed(integrity):
        limitations.append(
            {
                "surface": "bundle_integrity",
                "status": integrity["status"],
                "message": integrity["summary"],
                "paths": [
                    *integrity["modified_paths"],
                    *integrity["missing_paths"],
                    *integrity["symlink_paths"],
                    *integrity["unexpected_paths"],
                ][:10],
            }
        )
    # Reports the tooling wrote into the run after it was finalized (the explorer page, rendered reports, the
    # handoff and its companions) are readable by an assessor but not hashed: writing them into the manifest
    # would change its digest after it was handed over. They are named so nobody mistakes them for evidence.
    unhashed_outputs = [path for path in integrity["unlisted_paths"] if is_post_finalization_output(path)]
    if unhashed_outputs:
        limitations.append(
            {
                "surface": "bundle_integrity",
                "status": "unhashed_outputs",
                "message": (
                    f"{len(unhashed_outputs)} report file(s) in the run were written after it was finalized and are not "
                    f"in bundle-hashes.json ({', '.join(unhashed_outputs[:5])}"
                    + (f" and {len(unhashed_outputs) - 5} more" if len(unhashed_outputs) > 5 else "")
                    + "): nothing proves they match the run's evidence, and they are not copied into a customer pack. "
                    "Regenerate them from the run before relying on them."
                ),
                "paths": unhashed_outputs[:10],
            }
        )
    if not integrity_failed(integrity):
        # Files the hash manifest does not name, other than the outputs the tooling writes on request, were not
        # checked and are not copied into a customer pack.
        unlisted_files = [path for path in integrity["unlisted_paths"] if not is_post_finalization_output(path)]
        if unlisted_files:
            limitations.append(
                {
                    "surface": "bundle_integrity",
                    "status": "unlisted_files",
                    "message": (
                        f"{len(unlisted_files)} file(s) in the run are not in bundle-hashes.json, so they were not "
                        "checked and are not copied into a customer pack."
                    ),
                    "paths": unlisted_files[:10],
                }
            )
    recomputed = _mapping(bundle.recomputed_validation())
    recomputed_summary = summarize_recomputed_validation(recomputed, validation)
    recomputed_failed = recomputed.get("valid") is False
    if recomputed_failed:
        limitations.append(
            {
                "surface": "contract_validation",
                "status": "legacy_unresolved_refs" if recomputed_summary["only_legacy_unresolved_refs"] else "recomputed_invalid",
                "message": recomputed_summary["summary"],
                "error_count": recomputed_summary["error_count"],
                "legacy_unresolved_ref_count": recomputed_summary["legacy_unresolved_ref_count"],
            }
        )
    validation_valid = validation.get("valid") if validation else None
    write_actions = data_handling.get("write_actions") is True or api_safety.get("write_actions") is True
    unsupported_claims = [str(item) for item in proof.get("unsupported_claims") or [] if str(item)]

    status_reasons = [
        reason
        for reason, failed in (
            ("validation_invalid", validation_valid is False),
            (
                "legacy_unresolved_refs" if recomputed_summary["only_legacy_unresolved_refs"] else "recomputed_validation_failed",
                recomputed_failed,
            ),
            (f"bundle_integrity_{integrity['status']}", integrity_failed(integrity)),
            ("not_read_only", not read_only),
            ("content_reads", not no_content_reads),
            ("write_actions", write_actions),
        )
        if failed
    ]
    if status_reasons:
        status = "unusable"
    elif validation_valid is None or not api.get("present") or not proof.get("present"):
        status = "incomplete"
    elif limitations or blockers or unsupported_claims or int(accepted_risks.get("stale_count") or 0) > 0:
        status = "ready_with_limitations"
    else:
        status = "ready"

    data_handling_relative = str(manifest.get("data_handling_path") or "data-handling.json")
    api_relative = str(manifest.get("api_inventory_path") or "api-inventory.json")
    audit_plan_relative = str(manifest.get("audit_plan_path") or "audit-plan.json")
    live_readiness_relative = str(manifest.get("live_readiness_path") or "live-readiness.json")
    report_pack_relative = str(manifest.get("report_pack_path") or "reports/report-pack.json")
    validation_relative = str(manifest.get("validation_path") or "validation.json")
    validation_summary = _validation_summary(
        validation,
        path=str(validation_path) if validation_path is not None else str(run_path / validation_relative),
    )
    reviewer_summary = _reviewer_summary(
        report_pack=report_pack,
        proof_rows=_dict_rows(proof.get("proof_table")),
        limitations=limitations,
        blockers=blockers,
        unsupported_claims=unsupported_claims,
        stale_accepted=_dict_rows(accepted_risks.get("stale")),
    )
    artifacts = [
        _artifact_row(run_path, "run-manifest.json", "Run identity, selected collectors, contract status, and artifact paths."),
        _artifact_row(run_path, "summary.json", "Top-level run summary and collector status."),
        _artifact_row(run_path, data_handling_relative, "Read-only, no-content-read, write-action, and scope-risk declaration."),
        _artifact_row(run_path, api_relative, "Endpoint-level API call ledger and safety classification."),
        _artifact_row(run_path, audit_plan_relative, "Expected collectors, scope gates, blockers, and quality gate."),
        _artifact_row(run_path, live_readiness_relative, "Trusted and untrusted collector surfaces with blocker summary."),
        _artifact_row(run_path, report_pack_relative, "Executive report pack, findings, proof table, limitations, and QA."),
        _artifact_row(run_path, "findings/findings.json", "Raw finding register with evidence refs."),
        _artifact_row(run_path, "ai_context.json", "AI-safe bundle context and artifact index."),
        _artifact_row(run_path, "index/evidence.sqlite", "Indexed normalized evidence for replay and lookup."),
        _artifact_row(run_path, validation_relative, "Bundle contract validation result."),
    ]
    citations = _dedupe_citations(
        [_citation(data_handling_relative, reason="Read-only and no-content-read declaration.")]
        + (
            [_citation(api_relative, reason="API call ledger reviewed for handoff.")]
            if api.get("present")
            else []
        )
        + (
            [_citation(report_pack_relative, reason="Report pack reviewed for findings and proof.")]
            if report_pack_path is not None
            else []
        )
        + (
            [_citation(validation_relative, reason="Bundle contract validation result.")]
            if validation_path is not None
            else []
        )
    )

    return {
        "run_dir": str(run_path),
        "handoff_status": status,
        "selected_collectors": [row.get("collector") for row in _dict_rows(api.get("declared_collectors"))],
        "status_reasons": status_reasons,
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "tenant": {
            "name": summary.get("tenant_name") or manifest.get("tenant_name"),
            "id": manifest.get("tenant_id"),
            "platform": manifest.get("platform") or summary.get("platform") or "m365",
            "run_id": manifest.get("run_id") or summary.get("run_id"),
            "created_utc": manifest.get("created_utc") or summary.get("created_utc"),
        },
        "contract": {
            "valid": validation_valid,
            "issue_count": validation.get("issue_count"),
            "error_count": validation.get("error_count"),
            "warning_count": validation.get("warning_count"),
            "path": str(validation_path) if validation_path is not None else str(run_path / validation_relative),
            "recomputed": recomputed_summary,
        },
        "integrity": integrity,
        "validation_summary": validation_summary,
        "safety": {
            "collection_notices": data_handling.get("collection_notices") or [],
            "read_only": read_only,
            "no_content_reads": no_content_reads,
            "write_actions": write_actions,
            "scope_risk": scope_risk,
            "write_capable_scopes": write_capable_scopes,
            "observation_basis": _observation_basis(api_safety),
            "replay_source": api_safety.get("replay_source") if _observation_basis(api_safety) == _REPLAY_BASIS else None,
            "observed_log_complete": api_safety.get("observed_log_complete"),
        },
        "quality": {
            "audit_plan_status": _mapping(audit_plan.get("quality_gate")).get("status"),
            "live_readiness": live_readiness.get("trust_level") or _offline_live_readiness(manifest, summary, metadata),
            "coverage_gap_count": len(limitations),
            "blocker_count": len(blockers),
            "unsupported_claim_count": len(unsupported_claims),
            "accepted_risk_count": int(accepted_risks.get("count") or 0),
            "stale_accepted_risk_count": int(accepted_risks.get("stale_count") or 0),
            "expiring_accepted_risk_count": int(accepted_risks.get("expiring_soon_count") or 0),
        },
        "counts": {
            "findings": int(proof_counts.get("findings") or len(bundle.finding_rows())),
            "proof_rows": int(proof_counts.get("proof_rows") or 0),
            "supported_proof_rows": int(proof_counts.get("supported") or 0),
            # ``api_calls`` keeps its meaning: the declared call rows. The observed figures come from the transport ledger.
            "api_calls": int(_mapping(api.get("counts")).get("observed_calls") or len(_dict_rows(api.get("observed_calls")))),
            "declared_calls": int(_mapping(api.get("counts")).get("observed_calls") or len(_dict_rows(api.get("observed_calls")))),
            "observed_graph_requests": _mapping(api.get("counts")).get("observed_graph_requests"),
            "observed_teams_admin_rest_requests": _mapping(api.get("counts")).get("observed_teams_admin_rest_requests"),
            "observed_sharepoint_admin_rest_requests": _mapping(api.get("counts")).get("observed_sharepoint_admin_rest_requests"),
            "observed_commands": _mapping(api.get("counts")).get("observed_commands"),
            "observed_outside_declared": _mapping(api.get("counts")).get("observed_outside_declared"),
        },
        "reviewer_summary": reviewer_summary,
        "accepted_risks": accepted_risks,
        "artifacts": artifacts,
        "review_commands": {
            "render_report": f"auditex report render {run_path} --format md",
            "api_calls": f"auditex report api-calls {run_path} --format md",
            "proof_table": f"auditex report proof-table {run_path} --format md",
            "handoff": f"auditex report handoff {run_path} --format md",
        },
        "limitations": limitations,
        "blockers": blockers,
        "unsupported_claims": unsupported_claims,
        "findings_source": proof.get("findings_source"),
    }


def _status_counts_text(statuses: Any) -> str:
    if not isinstance(statuses, Mapping) or not statuses:
        return ""
    return ", ".join(f"{key}: {statuses[key]}" for key in sorted(statuses, key=str))


def _admin_rest_summary_lines(counts: Mapping[str, Any], selected_collectors: Iterable[str]) -> list[str]:
    selected = set(selected_collectors)
    lines = []
    for label, field, collector in (
        ("Teams REST", "observed_teams_admin_rest_requests", "teams_policy"),
        ("SharePoint admin REST", "observed_sharepoint_admin_rest_requests", "sharepoint_admin"),
    ):
        count = counts.get(field) or 0
        if count or collector in selected:
            lines.append(f"- Observed {label} requests: {_markdown_cell(count)}")
    return lines


def _ledger_summary_lines(inventory: Mapping[str, Any]) -> list[str]:
    """The headline figures of the transport-observed ledger, or a plain statement that there is none."""
    ledger = _mapping(inventory.get("observed_ledger"))
    counts = _mapping(inventory.get("counts"))
    safety = _mapping(inventory.get("safety"))
    if _observation_basis(safety) == _REPLAY_BASIS:
        return [f"- Observed calls: none ({_replay_text(safety)}; there was no tenant traffic to observe)"]
    if not ledger:
        return ["- Observed calls: no transport ledger in this bundle (the call list is declared, not observed)"]
    if _observation_basis(safety) != _TRANSPORT_BASIS:
        return ["- Observed calls: none (this provider's calls are not instrumented; the call list is declared, not observed)"]
    return [
        f"- Observed Graph requests: {_markdown_cell(counts.get('observed_graph_requests'))}",
        *_admin_rest_summary_lines(counts, (row.get("collector") for row in _dict_rows(inventory.get("declared_collectors")))),
        f"- Observed commands: {_markdown_cell(counts.get('observed_commands'))}",
        f"- Observed calls outside the declared set: {_markdown_cell(counts.get('observed_outside_declared'))}",
        f"- Refused calls: {_markdown_cell(counts.get('refused_calls'))}",
    ]


def _observed_ledger_markdown(inventory: Mapping[str, Any], *, level: str = "##") -> list[str]:
    """The transport-observed ledger as Markdown: what the audit log shows was sent, not what collectors declared."""
    ledger = _mapping(inventory.get("observed_ledger"))
    safety = _mapping(inventory.get("safety"))
    lines = ["", f"{level} Observed calls (transport ledger)", ""]
    if _observation_basis(safety) == _REPLAY_BASIS:
        lines.append(
            f"No transport ledger applies: the evidence was {_replay_text(safety)}. The declared call list above is "
            "what the collectors report for the replayed sample, not a record of requests sent."
        )
        return lines
    if not ledger:
        lines.append(
            "No transport ledger in this bundle: the call list above is declared by the collectors, not observed. "
            "Do not read it as a record of what was sent."
        )
        return lines
    log = _mapping(ledger.get("log"))
    graph = _mapping(ledger.get("graph"))
    teams = _mapping(ledger.get("teams_admin_rest"))
    sharepoint = _mapping(ledger.get("sharepoint_admin_rest"))
    commands = _mapping(ledger.get("commands"))
    outside = _mapping(ledger.get("outside_declared"))
    basis = str(ledger.get("basis") or "")
    lines.append(f"- Basis: {_markdown_cell(basis)}")
    if basis != "transport_audit_log":
        lines.append(
            "- This provider's calls are not instrumented. Nothing below was observed; the declared call list is the "
            "only record, and it is declared, not observed."
        )
        return lines
    lines.extend(
        [
            f"- Audit log complete: {_markdown_cell(safety.get('observed_log_complete'))}"
            f" (readable: {_markdown_cell(log.get('readable'))}, malformed lines: {_markdown_cell(log.get('malformed_lines'))})",
            f"- Graph requests attempted: {_markdown_cell(graph.get('request_attempts'))}"
            f" (batch requests: {_markdown_cell(graph.get('batch_requests'))},"
            f" inner calls: {_markdown_cell(graph.get('batch_inner_requests'))},"
            f" unverified batches: {_markdown_cell(graph.get('unverified_batch_requests'))})",
            f"- Methods seen: {_markdown_cell(', '.join(str(item) for item in graph.get('methods_seen') or []))}",
            f"- Commands executed: {_markdown_cell(sum(int(row.get('count') or 0) for row in _dict_rows(commands.get('executed'))))}",
            "- Refused calls: "
            + _markdown_cell(sum(int(part.get('refused_count') or 0) for part in (graph, sharepoint, commands))),
            f"- Calls outside the declared set: {_markdown_cell(outside.get('count'))}",
        ]
    )
    lines.extend(["", f"{level}# Graph requests", "", "| Method | Endpoint | API version | Count | Statuses |", "| --- | --- | --- | --- | --- |"])
    graph_rows = _dict_rows(graph.get("endpoints"))
    if graph_rows:
        for row in graph_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("method")),
                        _markdown_cell(row.get("endpoint")),
                        _markdown_cell(row.get("api_version")),
                        _markdown_cell(row.get("count")),
                        _markdown_cell(_status_counts_text(row.get("statuses"))),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  |  | No Graph requests in the audit log. |  |")
    for label, section in (("Teams REST", teams), ("SharePoint admin REST", sharepoint)):
        rest_rows = _dict_rows(section.get("endpoints"))
        if not rest_rows:
            continue
        lines.extend(["", f"{level}# {label} requests", "", "| Method | Host | Path | Count | Statuses |", "| --- | --- | --- | --- | --- |"])
        for row in rest_rows:
            lines.append(
                "| " + " | ".join([
                    _markdown_cell(row.get("method")),
                    _markdown_cell(row.get("host")),
                    _markdown_cell(row.get("path")),
                    _markdown_cell(row.get("count")),
                    _markdown_cell(_status_counts_text(row.get("statuses"))),
                ]) + " |"
            )
    lines.extend(["", f"{level}# Commands", "", "| Adapter | Command | Count | Statuses | Read-only |", "| --- | --- | --- | --- | --- |"])
    command_rows = _dict_rows(commands.get("executed"))
    if command_rows:
        for row in command_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("adapter")),
                        _markdown_cell(row.get("command")),
                        _markdown_cell(row.get("count")),
                        _markdown_cell(_status_counts_text(row.get("statuses"))),
                        _markdown_cell(row.get("read_only")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  | No commands in the audit log. |  |  |  |")
    refused = [
        *({"kind": "graph", "call": f"{row.get('method')} {row.get('endpoint')}", "reason": row.get("reason")} for row in _dict_rows(graph.get("refused"))),
        *({"kind": "sharepoint_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}", "reason": row.get("reason")} for row in _dict_rows(sharepoint.get("refused"))),
        *({"kind": "command", "call": f"{row.get('adapter')} {row.get('command')}", "reason": row.get("reason")} for row in _dict_rows(commands.get("refused"))),
    ]
    outside_rows = [
        *({"kind": "graph", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("graph"))),
        *({"kind": "teams_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("teams_admin_rest"))),
        *({"kind": "sharepoint_admin_rest", "call": f"{row.get('method')} {row.get('endpoint')}"} for row in _dict_rows(outside.get("sharepoint_admin_rest"))),
        *({"kind": "command", "call": f"{row.get('adapter')} {row.get('command')}"} for row in _dict_rows(outside.get("commands"))),
    ]
    if refused:
        lines.extend(["", f"{level}# Refused calls", "", "| Kind | Call | Reason |", "| --- | --- | --- |"])
        for row in refused:
            lines.append(f"| {_markdown_cell(row['kind'])} | {_markdown_cell(row['call'])} | {_markdown_cell(row['reason'])} |")
    if outside_rows:
        lines.extend(["", f"{level}# Calls outside the declared set", "", "| Kind | Call |", "| --- | --- |"])
        for row in outside_rows:
            lines.append(f"| {_markdown_cell(row['kind'])} | {_markdown_cell(row['call'])} |")
    return lines


def render_api_call_inventory_markdown(inventory: Mapping[str, Any]) -> str:
    calls = _dict_rows(inventory.get("observed_calls"))
    counts = _mapping(inventory.get("counts"))
    safety = _mapping(inventory.get("safety"))
    lines = [
        "# Auditex API Call Inventory",
        "",
        f"- Run: {_markdown_cell(inventory.get('run_dir'))}",
        f"- Platform: {_markdown_cell(inventory.get('platform'))}",
        f"- Declared calls: {_markdown_cell(counts.get('observed_calls', len(calls)))} (collector coverage rows: what the collectors report having run)",
        f"- Beta Graph calls: {_markdown_cell(counts.get('beta_calls', sum(1 for call in calls if call.get('api_version') == 'beta')))}",
        *_safety_lines(safety),
        *_ledger_summary_lines(inventory),
        "",
        "## Declared calls",
        "",
        "| Collector | Method | Endpoint | Status | Items | Data class |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if calls:
        for call in calls:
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
    lines.extend(_observed_ledger_markdown(inventory))
    return "\n".join(lines) + "\n"


def render_permissions_ledger_markdown(payload: Mapping[str, Any]) -> str:
    rows = _dict_rows(payload.get("collectors"))
    counts = _mapping(payload.get("counts"))
    platform = _text(payload.get("platform")).strip()
    # Missing-permission evidence exists only where a collector row recorded a requirement or an observation; with
    # none, "0 missing" would claim a check that never ran.
    recorded = bool(rows) and not payload.get("evidence_missing") and any(
        row.get("required_permissions") or row.get("observed_permissions") or row.get("missing_permissions")
        for row in rows
    )
    # With a row whose required permissions were not checked the total is a lower bound, not a result.
    needed = [row for row in rows if row.get("required_permissions") or row.get("missing_permissions")]
    unchecked = [row for row in needed if not (row.get("permissions_checked") or row.get("observed_permissions")
                                               or row.get("missing_permissions"))]
    missing_total = counts.get("missing_permissions")
    if unchecked:
        missing_total = (f"{_text(missing_total, '0')} known to be missing; not checked for {len(unchecked)} of "
                         f"{_plural_word(len(needed), 'collector')} (this is not zero missing)")
    required_total = counts.get("required_permissions")
    lines = [
        "# Auditex Permission Ledger",
        "",
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Platform: {_markdown_cell(_provider_label(platform) if platform else 'not recorded in this bundle')}",
        f"- Collectors: {_markdown_cell(counts.get('collectors', len(rows)))}",
        f"- Required permissions: {_markdown_cell(required_total if recorded else DATA_NOT_RECORDED)}",
        "- Missing permissions: "
        + (_markdown_cell(missing_total) if recorded else _markdown_cell(f"{DATA_NOT_RECORDED} (no permission evidence; this is not zero missing)")),
        "- Observed permissions are the permissions the run recorded for each collector; a blank cell means none "
        "were recorded, not that none were needed or that none were missing.",
        "",
        "| Collector | Status | Required | Observed | Missing | Calls | Next step |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    if rows:
        for row in rows:
            required = row.get("required_permissions") or []
            observed = row.get("observed_permissions") or []
            missing = row.get("missing_permissions") or []
            if missing:
                missing_text = ", ".join(str(item) for item in missing)
            elif row in unchecked:
                missing_text = "not recorded"
            else:
                missing_text = "none"
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("collector")),
                        _markdown_cell(_shown_data(row.get("status"))),
                        _markdown_cell(", ".join(str(item) for item in required) or "none declared"),
                        _markdown_cell(", ".join(str(item) for item in observed) or "not recorded"),
                        _markdown_cell(missing_text),
                        _markdown_cell(_shown_data(row.get("observed_call_count"), count=True)),
                        _markdown_cell(row.get("next_step")),
                    ]
                )
                + " |"
            )
    else:
        lines.append("|  |  |  |  | No permission rows in this bundle. |  |  |")
    return "\n".join(lines) + "\n"


def _handoff_call_lines(
    counts: Mapping[str, Any], safety: Mapping[str, Any], selected_collectors: Iterable[str] = (),
) -> list[str]:
    declared = counts.get("declared_calls", counts.get("api_calls"))
    lines = [f"- Declared calls: {_markdown_cell(declared)} (collector coverage rows, not a record of what was sent)"]
    if _observation_basis(safety) == _REPLAY_BASIS:
        lines.append(f"- Observed calls: none ({_replay_text(safety)})")
    elif _observation_basis(safety) == _TRANSPORT_BASIS and counts.get("observed_graph_requests") is not None:
        lines.extend(
            [
                f"- Observed Graph requests: {_markdown_cell(counts.get('observed_graph_requests'))}",
                *_admin_rest_summary_lines(counts, selected_collectors),
                f"- Observed commands: {_markdown_cell(counts.get('observed_commands'))}",
                f"- Observed calls outside the declared set: {_markdown_cell(counts.get('observed_outside_declared'))}",
            ]
        )
    else:
        lines.append("- Observed calls: none recorded (the declared calls are declared, not observed)")
    return lines


def _handoff_findings_text(payload: Mapping[str, Any], counts: Mapping[str, Any]) -> str:
    source = _text(payload.get("findings_source")).strip()
    if source in {"missing", "unreadable"}:
        return f"unavailable (the findings source is {source}; this is not an empty register)"
    return _markdown_cell(counts.get("findings"))


def _handoff_review_blocks(payload: Mapping[str, Any]) -> list[str]:
    """Limitations, blockers and accepted-risk review of a handoff, in the order the operator document keeps them."""
    accepted_risks = _mapping(payload.get("accepted_risks"))
    lines: list[str] = []
    limitations = _dict_rows(payload.get("limitations"))
    if limitations:
        lines.extend(["", "## Limitations", ""])
        for item in limitations:
            lines.append(f"- {_markdown_cell(item.get('surface'))}: {_markdown_cell(item.get('message') or item.get('status'))}")
    blockers = _dict_rows(payload.get("blockers"))
    if blockers:
        lines.extend(["", "## Blockers", ""])
        for item in blockers:
            lines.append(f"- {_markdown_cell(item.get('collector') or item.get('id') or 'blocker')}: {_markdown_cell(item.get('message') or item.get('error') or item.get('reason'))}")
    stale_accepted = _dict_rows(accepted_risks.get("stale"))
    expiring_accepted = _dict_rows(accepted_risks.get("expiring_soon"))
    if stale_accepted or expiring_accepted:
        lines.extend(["", "## Accepted Risk Review", ""])
        for item in stale_accepted:
            lines.append(
                f"- Stale: {_markdown_cell(item.get('id'))} expires {_markdown_cell(item.get('expires_on'))}"
            )
        for item in expiring_accepted:
            lines.append(
                f"- Expiring soon: {_markdown_cell(item.get('id'))} expires {_markdown_cell(item.get('expires_on'))}"
            )
    return lines


_PACK_VERIFY_COMMAND = "auditex report verify-pack <pack-dir>"
_PACK_FILE_CHECK_NOTE = (
    "File verification only shows that the files of this pack still match `checksums.sha256`; it is not the audit "
    "outcome. The outcome is the status, limitations and blockers in this document."
)


def _pack_evidence_note(included: Iterable[str]) -> str:
    """Why a pack reader cannot open the records that the proof rows cite, and how the auditor's copy can be checked."""
    note = ("The proof rows cite records in `normalized/` of the original run. Those files stay with the auditor who holds "
            "the run; this pack does not contain them.")
    if "bundle-hashes.json" in set(included):
        note += " Their SHA-256 values are in `source-artifacts/bundle-hashes.json`, so a copy you ask for can be checked."
    return note


def _pack_validation_reference(included: Iterable[str]) -> str:
    """Where a pack reader finds the validation result: the copy under ``source-artifacts/``, or an explicit absence."""
    if "validation.json" in set(included):
        return "`source-artifacts/validation.json`"
    return "not included in this pack (`validation.json` stays with the original run)"


def _pack_opening_lines(payload: Mapping[str, Any], included: Iterable[str]) -> list[str]:
    """The run identity and the pack-only verification route, ahead of any inventory (customer pack handoff)."""
    tenant = _mapping(payload.get("tenant"))
    quality = _mapping(payload.get("quality"))
    return [
        f"- Run ID: {_markdown_cell(tenant.get('run_id')) or DATA_NOT_RECORDED}",
        f"- Run date: {_markdown_cell(tenant.get('created_utc')) or DATA_NOT_RECORDED}",
        f"- Provider: {_provider_label(_text(tenant.get('platform')).strip()) if _text(tenant.get('platform')).strip() else DATA_NOT_RECORDED}",
        "- Handling: customer pack profile (identifiers masked for sharing)",
        f"- Evidence: {_pack_evidence_note(included)}",
        f"- Readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}",
        f"- Validation result file: {_pack_validation_reference(included)}",
        "",
        "## Verify this pack first",
        "",
        f"- `{_PACK_VERIFY_COMMAND}` (needs only this pack, not the original run). Add `--expect-manifest-sha256` and "
        "`--expect-checksums-sha256` with values received through a separate channel when origin matters.",
        "- Optional independent check (needs only this pack): compute the SHA-256 of each file yourself and compare it with "
        "the line for that file in `checksums.sha256`.",
        f"- {_PACK_FILE_CHECK_NOTE}",
    ]


def render_enterprise_handoff_markdown(payload: Mapping[str, Any], *, pack_included: Iterable[str] | None = None) -> str:
    """The handoff document. ``pack_included`` (the run-relative names of the source artifacts copied into a customer
    pack) selects the pack reader's version: identity, verification and limitations first, commands that need the
    original run marked as such, and files split into those received and those that stay with the run."""
    pack = pack_included is not None
    included = list(pack_included or [])
    tenant = _mapping(payload.get("tenant"))
    contract = _mapping(payload.get("contract"))
    validation_summary = _mapping(payload.get("validation_summary"))
    safety = _mapping(payload.get("safety"))
    quality = _mapping(payload.get("quality"))
    counts = _mapping(payload.get("counts"))
    reviewer_summary = _mapping(payload.get("reviewer_summary"))
    accepted_risks = _mapping(payload.get("accepted_risks"))
    commands = _mapping(payload.get("review_commands"))
    artifacts = _dict_rows(payload.get("artifacts"))
    lines = [
        "# Auditex Enterprise Handoff",
        "",
        REPORT_DISCLAIMER,
        "",
        *(_pack_opening_lines(payload, included) if pack else []),
        *(["", "## Pack Summary", ""] if pack else []),
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Status: {_markdown_cell(payload.get('handoff_status'))}"
        + (f" ({_markdown_cell(', '.join(payload.get('status_reasons') or []))})" if payload.get("status_reasons") else ""),
        f"- Run status: {_markdown_cell(_handoff_run_status(payload))}",
        f"- Tenant: {_markdown_cell(tenant.get('name'))}",
        f"- Platform: {_markdown_cell(tenant.get('platform'))}",
        f"- Contract valid: {_markdown_cell(_check_text(contract.get('valid'), passed='yes', failed='no'))}",
        f"- Validation: {_validation_line(validation_summary)}",
        f"- Recomputed validation: {_markdown_cell(_check_text(_mapping(contract.get('recomputed')).get('valid')))}",
        f"- Run integrity: {_markdown_cell(_integrity_line(_mapping(payload.get('integrity'))))}",
        *_safety_lines(safety),
        f"- Audit quality: {_markdown_cell(quality.get('audit_plan_status'))}",
        f"- Live readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}",
        f"- Findings: {_handoff_findings_text(payload, counts)}",
        f"- Proof reference rows (all rules; not findings): {_markdown_cell(counts.get('proof_rows'))}"
        f", of which {_markdown_cell(counts.get('supported_proof_rows'))} supported",
        f"- Findings with a proof row that is not supported: {_markdown_cell(quality.get('unsupported_claim_count'))}",
        *_handoff_call_lines(counts, safety, payload.get("selected_collectors") or []),
        f"- Accepted risks: {_markdown_cell(accepted_risks.get('count'))}",
        f"- Stale accepted risks: {_markdown_cell(accepted_risks.get('stale_count'))}",
        "",
        *(_handoff_review_blocks(payload)[1:] + [""] if pack else []),
        "## Review Commands" if not pack else "## Commands",
        "",
    ]
    if pack:
        lines.extend([
            f"- `{_PACK_VERIFY_COMMAND}`: needs only this pack.",
            "- The commands below need the original run directory, which this pack does not contain; they are for the "
            "operator who ran the audit, and a pack-only reader cannot run them:",
        ])
    for key in ("render_report", "api_calls", "proof_table", "handoff"):
        if commands.get(key):
            lines.append(f"- {_markdown_code(commands.get(key))}" + (" (needs the original run)" if pack else ""))
    start_here = _dict_rows(reviewer_summary.get("start_here"))
    if start_here:
        lines.extend(["", "## Start Here", ""])
        for row in start_here:
            lines.append(f"- {_markdown_code(row.get('section'))}: {_markdown_cell(row.get('reason'))}")
    prove_this = _dict_rows(reviewer_summary.get("prove_this"))
    if prove_this:
        lines.extend(["", "## Prove This", "", "| Finding | Severity | Proof | Artifact | Record |", "| --- | --- | --- | --- | --- |"])
        for row in prove_this:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _markdown_cell(row.get("finding_id")),
                        _markdown_cell(row.get("severity")),
                        _markdown_cell(row.get("proof_status")),
                        _markdown_cell(row.get("artifact_path")),
                        _markdown_cell(row.get("record_key")),
                    ]
                )
                + " |"
            )

    def artifact_row(artifact: Mapping[str, Any], where: str | None = None) -> str:
        cells = [_markdown_cell(artifact.get("path"))]
        if where is not None:
            cells.append(_markdown_cell(where))
        cells.extend([_markdown_cell(artifact.get("present")), _markdown_cell(artifact.get("purpose")),
                      _markdown_cell(artifact.get("sha256"))])
        return "| " + " | ".join(cells) + " |"

    if not pack:
        lines.extend(["", "## Review Artifacts", "", "| Path | Present | Purpose | SHA-256 |", "| --- | --- | --- | --- |"])
        lines.extend(artifact_row(artifact) for artifact in artifacts)
        lines.extend(_handoff_review_blocks(payload))
        return "\n".join(lines) + "\n"
    received = [row for row in artifacts if _text(row.get("path")) in set(included)]
    withheld = [row for row in artifacts if _text(row.get("path")) not in set(included)]
    header = ["| Path in the run | Where in this pack | Present in the run | Purpose | SHA-256 |",
              "| --- | --- | --- | --- | --- |"]
    lines.extend([
        "", "## Files You Received", "",
        "Redacted derivatives of the run's own files, copied under `source-artifacts/` (the original files stay with the run).",
        "", *header,
    ])
    lines.extend(artifact_row(row, f"source-artifacts/{_text(row.get('path'))}") for row in received)
    if not received:
        lines.append("|  | No run artifacts were copied into this pack. |  |  |  |")
    lines.extend(["", "## Original-Run Material And Unavailable Items", "",
                  "Not in this pack: available only to the operator who holds the original run.", "",
                  _pack_evidence_note(included), "", *header])
    lines.extend(artifact_row(row, "not included (original run only)") for row in withheld)
    if not withheld:
        lines.append("|  | Nothing is withheld from the listed artifacts. |  |  |  |")
    return "\n".join(lines) + "\n"


def _proof_status_lines(payload: Mapping[str, Any]) -> list[str]:
    """The headline figures of a proof table, each named for what it counts.

    Findings and proof reference rows are different things: a finding has none, one or several rows, and a row can be
    unsupported while another row of the same finding resolves. Totals are run-wide (every rule); the per-rule counts
    are listed apart. A missing or unreadable findings source is stated as such and never shown as zero findings.
    """
    rows = _dict_rows(payload.get("proof_table"))
    counts = _mapping(payload.get("counts"))
    source = _text(payload.get("findings_source")).strip()
    finding_total = counts.get("findings")
    if source in {"missing", "unreadable"}:
        findings_text = f"unavailable (the findings source is {source}; this is not an empty register)"
        finding_total = None
    elif source == "empty":
        findings_text = "0 (the findings register is empty)"
    else:
        findings_text = _markdown_cell(finding_total) if _is_count(finding_total) else DATA_NOT_RECORDED
    row_total = counts.get("proof_rows", len(rows))
    supported = counts.get("supported")
    missing = counts.get("missing_evidence")
    unsupported = counts.get("unsupported")
    lines = [
        f"- Findings: {findings_text}",
        f"- Proof reference rows, all rules in this run: {_markdown_cell(row_total)} (rows are not findings; one finding can have several)",
        f"- Rows supported: {_markdown_cell(_shown_data(supported, count=True))}",
        f"- Rows with missing evidence: {_markdown_cell(_shown_data(missing, count=True))}",
        f"- Rows unsupported or unresolved: {_markdown_cell(_shown_data(unsupported, count=True))}",
    ]
    with_rows = {_text(row.get("finding_id") or row.get("id")) for row in rows} - {""}
    if _is_count(finding_total) and len(with_rows) <= finding_total:
        lines.append(f"- Findings with no proof row: {finding_total - len(with_rows)}")
    unsupported_claims = [str(item) for item in payload.get("unsupported_claims") or [] if str(item)]
    if unsupported_claims:
        lines.append(f"- Findings with a row that is not supported: {len(unsupported_claims)}")
    by_rule = _dict_rows(payload.get("proof_rows_by_rule"))
    if by_rule:
        lines.append(
            "- Rows per rule (that rule only): "
            + ", ".join(f"{_markdown_cell(entry.get('rule_id'))}: {_markdown_cell(entry.get('rows'))}" for entry in by_rule[:10])
            + (f" and {len(by_rule) - 10} more" if len(by_rule) > 10 else "")
        )
    return lines


def render_proof_table_markdown(payload: Mapping[str, Any], *, pack: bool = False) -> str:
    """The proof table; for a customer ``pack`` it says that the cited records are not in the pack."""
    rows = _dict_rows(payload.get("proof_table"))
    lines = [
        "# Auditex Proof Table",
        "",
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Report pack: {_markdown_cell(payload.get('report_pack_path'))}",
        *_proof_status_lines(payload),
        "",
        *([_pack_evidence_note(()), ""] if pack else []),
        "| Finding | Rule | Proof | Collector | Artifact | Record | Pointer |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    if rows:
        for row in rows:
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
    return "\n".join(lines) + "\n"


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


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _ce_plus_words(value: Any) -> str:
    return _text(value, "").replace("_", " ")


def _ce_plus_age(run: Mapping[str, Any]) -> str:
    age = run.get("evidence_age_days")
    if not isinstance(age, int) or isinstance(age, bool):
        return "age not established"
    return f"{age} day{'' if age == 1 else 's'} old on {_text(run.get('as_of'), '')}"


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
                "findings": ", ".join(str(item) for item in observed.get("finding_ids") or [])
                or ("none" if _is_count(observed.get("open_finding_count")) else "not established"),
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
        ("Evidence date", _text(run.get("evidence_collected_utc"), "") or "not established"),
        ("Evidence age", _ce_plus_age(run)),
        ("Platform", _CE_PLUS_PLATFORMS.get(platform, platform)),
        (
            "Catalogue",
            f"{_text(payload.get('catalogue_version'), '')}; requirements {_text(payload.get('requirements_version'), '')}; "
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
        "<tr>" + "".join(f"<td>{_html(row.get(field))}</td>" for _, field in columns) + "</tr>" for row in rows
    ) or f"<tr><td colspan=\"{len(columns)}\">No rows</td></tr>"
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (f"<h{level}>{_html(title)}</h{level}><table class=\"register{scroll}\"><thead><tr>{head}</tr></thead>"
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
            f"<td>{_status_word(row.get('status'))} <span>evidence {_html(row.get('state'))}</span></td>"
            f"<td>{_html(row.get('proof'))}</td></tr>"
            + (f'<tr class="finding-text"><td colspan="3">{facts}</td></tr>' if facts else "")
            + "</tbody>"
        )
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (f"<h{level}>{_html(title)}</h{level}><table class=\"register register-findings{scroll}\"><thead><tr>"
            '<th scope="col">Requirement</th><th scope="col">Outcome</th><th scope="col">Proof still needed</th>'
            f"</tr></thead>{''.join(blocks)}</table>")


def render_ce_plus_html(payload: Mapping[str, Any]) -> str:
    tables = _ce_plus_tables(payload)
    source = _mapping(payload.get("source"))
    items = "".join(f"<li><strong>{_html(label)}:</strong> {_html(text)}</li>" for label, text in _ce_plus_header(payload))
    quality = "".join(
        f"<li><strong>{_html(label)}:</strong> {_html(text)}</li>" for label, text in _ce_plus_quality_lines(payload)
    )
    parts = [
        "<!doctype html>",
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Auditex CE+ practice run</title>",
        _HTML_STYLE,
        "</head><body><header class=\"band\">",
        "<h1>Auditex CE+ practice run</h1>",
        f"<p class=\"report-disclaimer\">{_html(payload.get('disclaimer'))}</p>",
        f"<ul>{items}</ul></header><main>",
        f"<section><h2>Evidence quality</h2><ul>{quality}</ul></section>",
        f"<section>{_ce_plus_html_table('Next proof to gather', tables['actions'], _CE_PLUS_ACTION_COLUMNS)}</section>",
        "<section><h2>Requirements</h2>"
        + "".join(
            _ce_plus_requirements_html(_ce_plus_words(theme).capitalize(), rows)
            for theme, rows in tables["themes"].items()
        )
        + "</section>",
        f"<section>{_ce_plus_html_table('CE+ assessor tests', tables['tests'], _CE_PLUS_TEST_COLUMNS)}</section>",
        f"<section><h2>Ranking formula</h2><p>{_html(payload.get('ranking_formula'))}</p></section>",
        f"<section><h2>Source</h2><p>{_html(source.get('document_title'))}, {_html(source.get('document_url'))}, "
        f"{_html(source.get('licence'))}. The wording here is Auditex's own.</p></section>",
        "</main></body></html>",
    ]
    return "\n".join(parts) + "\n"


def _write_text_artifact(
    path: Path, content: str, context: RedactionContext | None = None, settle: Callable[[str], str] | None = None,
    *, writer: Callable[[Path, str], Any] = write_private_text,
) -> dict[str, Any]:
    # Every generated customer-pack file passes the shared output redaction at the last step; the digest the
    # manifest records is therefore the digest of what the customer receives. ``settle`` lets one payload kind put
    # back its own fixed field names after that pass (``ce_plus.restore_fixed_fields``).
    text = redact_output(content, profile=PROFILE_CUSTOMER_PACK, context=context, markup=True)
    writer(path, settle(text) if settle is not None else text)
    return {
        "path": str(path),
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": _sha256_file(path),
    }


_CUSTOMER_SAFE_SOURCE_ARTIFACTS: tuple[tuple[str, str], ...] = (
    ("run-manifest.json", "Run identity, selected collectors, contract status, and artifact paths."),
    ("summary.json", "Top-level run summary and collector status."),
    ("data-handling.json", "Read-only, no-content-read, write-action, and scope-risk declaration."),
    ("api-inventory.json", "Endpoint-level API call ledger and safety classification."),
    ("audit-plan.json", "Expected collectors, scope gates, blockers, and quality gate."),
    ("live-readiness.json", "Trusted and untrusted collector surfaces with blocker summary."),
    ("reports/report-pack.json", "Executive report pack, findings, proof table, limitations, and QA."),
    ("validation.json", "Bundle contract validation result."),
    ("ai_context.json", "AI-safe bundle context and artifact index."),
    ("bundle-hashes.json", "SHA-256 of every run artifact as it was when the run was finalized."),
)


def _plain_run_file(run_path: Path, relative: str) -> tuple[Path | None, str | None]:
    """The regular file ``relative`` names in the run, or ``(None, reason)``. A link, or a link anywhere on the path, is refused."""
    root = Path(os.path.abspath(run_path))
    candidate = root / relative
    if os.path.islink(candidate):
        return None, "symbolic_link"
    if not candidate.is_file():
        return None, "missing"
    return candidate, None


# The one source artifact that records where the operator ran the audit. It is copied with those paths made
# pack-relative, and says so (``transformed``), so ``verify-pack`` can still tie it to ``bundle-hashes.json``.
_PACK_RELATIVE_PATHS = "pack_relative_paths"
# Every other JSON source artifact is a redacted derivative of the run's own file (customer-pack profile, the run's
# pseudonym key, paths made pack-relative): the private original stays in the run, the pack carries the derivative, and the row
# records the digest of the original (``source_sha256``, the one ``bundle-hashes.json`` lists) and of the copy.
_REDACTED_DERIVATIVE = "customer_pack_redaction"
# The hash manifest is the one artifact that cannot be derived: its bytes are what the run was verified against. It is
# copied verbatim only when the customer-pack redaction leaves it exactly as it is (it holds paths and digests); a
# run whose manifest the redaction would alter gets no pack, because the pack could not be verified.
_VERBATIM_IF_UNCHANGED = frozenset({"bundle-hashes.json"})
# Why the hash manifest leaves a file out (``bundle_integrity``): fixed codes, never a person's name. One string, as in
# ``ce_plus._KNOWN_RULE_REASONS``, because they are values and not field names.
_UNHASHED_REASONS = frozenset("redacted_operator_input append_only_log os_metadata".split())


def _redaction_changes_hash_manifest(payload: Any, run_path: Path, context: RedactionContext | None) -> bool:
    """Whether a customer copy of the hash manifest would need masking, so that it could not be the same file."""
    if isinstance(payload, Mapping) and isinstance(payload.get("excluded"), list):
        payload = {**payload, "excluded": [
            {key: value for key, value in row.items() if key != "reason" or value not in _UNHASHED_REASONS}
            if isinstance(row, Mapping) else row for row in payload["excluded"]]}
    local_free = _relabel_path_fields(_pack_safe(payload, run_path))
    return redact_output(local_free, profile=PROFILE_CUSTOMER_PACK, context=context) != payload


def _pack_relative_run_manifest(payload: Mapping[str, Any], run_path: Path) -> dict[str, Any]:
    """``run-manifest.json`` for a customer: no absolute path of the machine that ran the audit.

    Paths below the run become run-relative and ``run_dir`` the run folder name (as in the handoff). Paths the
    run was given elsewhere (the waiver file, the command line) keep only their file name.
    """
    safe = _pack_payload(payload, run_path)
    if "run_dir" in payload:
        safe["run_dir"] = run_path.name
    if isinstance(safe.get("command_line"), list):
        safe["command_line"] = [local_path_argument(item) for item in safe["command_line"]]
    return _relabel_path_fields(safe)


_PATH_FIELD = re.compile(r"(?:path|dir|directory|file)s?$", re.IGNORECASE)


def _relabel_path_fields(value: Any, key: str = "") -> Any:
    """Every absolute path under a path-named key (``waiver_path``, a nested ``input_path``), at any depth, as
    ``<local-path>/<name>``; run-relative references and every other value are unchanged."""
    if isinstance(value, Mapping):
        return {item_key: _relabel_path_fields(item, str(item_key)) for item_key, item in value.items()}
    if isinstance(value, list):
        return [_relabel_path_fields(item, key) for item in value]
    return local_path_label(value) if _PATH_FIELD.search(key) else value


def _copy_source_artifact(
    run_path: Path,
    output_root: Path,
    relative: str,
    purpose: str,
    listed: set[str] | None = None,
    context: RedactionContext | None = None,
    admit: Callable[[Path], None] | None = None,
    text_writer: Callable[[Path, str], Any] = write_private_text,
    bytes_writer: Callable[[Path, bytes], Any] = write_private_bytes,
) -> dict[str, Any]:
    """Copy one run artifact into the pack as a private file.

    A link is never followed. When the run has a hash manifest (``listed`` is its path set), only a file the
    manifest names is copied: the pack vouches for what the run produced, not for what was added later.
    Nothing is copied raw. ``run-manifest.json`` records the operator's absolute run path, which a pack for a
    customer must not carry, so its copy has paths made pack-relative (``transformed: "pack_relative_paths"``);
    every other JSON artifact is a redacted derivative under the customer-pack profile
    (``transformed: "customer_pack_redaction"``), because the originals hold identifiers and free text a customer
    file must not (the report pack keeps GUIDs and names so its references resolve inside the run; that is a private
    working property). A transformed row has ``source_sha256``, the digest of the run's own file (the one
    ``bundle-hashes.json`` lists), and ``sha256``, the digest of the copy. The hash manifest is copied verbatim only
    when redaction would not change it, else it is left out (``skipped_reason``). With a temporary key (a keyless
    run) every redacted JSON object copy gains the top-level ``pseudonym_notice``; the verbatim hash manifest holds no
    pseudonym and stays byte for byte, as ``verify-pack`` requires. ``admit`` is called with the destination just
    before it is written (a pack rebuild's check that it may replace what is there).
    """
    temporary = context is not None and context.temporary_key
    relative_path = Path(relative)
    if (relative_path.is_absolute() or relative_path.drive or ".." in relative_path.parts or "\\" in relative):
        return {"source_path": "<refused>", "purpose": purpose, "present": False,
                "customer_safe": False, "skipped_reason": "unsafe_input"}
    if relative_path.as_posix().startswith("operator-inputs/"):
        return {"source_path": relative, "purpose": purpose, "present": False,
                "customer_safe": False, "skipped_reason": "redacted_operator_input"}
    source, reason = _plain_run_file(run_path, relative)
    row: dict[str, Any] = {
        "source_path": relative,
        "purpose": purpose,
        "present": False,
        "customer_safe": True,
    }
    if source is None:
        if reason != "missing":
            row["skipped_reason"] = reason
            row["customer_safe"] = False
        return row
    if listed is not None and relative != "bundle-hashes.json" and relative not in listed:
        row["skipped_reason"] = "not_in_bundle_hashes"
        return row
    destination = output_root / relative
    admit_destination = admit if admit is not None else (lambda _path: None)
    guard_root = Path(os.path.abspath(run_path))
    try:
        source_bytes = read_run_file(guard_root, relative)
        payload = json.loads(source_bytes.decode("utf-8"))
    except (OSError, ValueError):
        payload = None
    if relative == "run-manifest.json" and isinstance(payload, Mapping):
        row["source_sha256"] = hashlib.sha256(source_bytes).hexdigest()
        row["transformed"] = _PACK_RELATIVE_PATHS
        manifest_copy = _settle_citations(
            redact_output(_pack_relative_run_manifest(payload, run_path), profile=PROFILE_CUSTOMER_PACK, context=context)
        )
        if temporary:
            manifest_copy = {**manifest_copy, "pseudonym_notice": TEMPORARY_KEY_NOTICE}
        admit_destination(destination)
        text_writer(destination, json.dumps(manifest_copy, indent=2, ensure_ascii=False) + "\n")
    elif isinstance(payload, (Mapping, list)):
        if relative in _VERBATIM_IF_UNCHANGED:
            if _redaction_changes_hash_manifest(payload, run_path, context):
                row["customer_safe"] = False
                row["skipped_reason"] = "redaction_would_change_hash_manifest"
                return row
            # Copy the same bytes that passed the redaction check, not a reopened path.
            admit_destination(destination)
            bytes_writer(destination, source_bytes)
        else:
            local_free = _relabel_path_fields(
                _pack_payload(payload, run_path) if isinstance(payload, Mapping) else _pack_safe(payload, run_path)
            )
            derived = settle_citations(redact_output(local_free, profile=PROFILE_CUSTOMER_PACK, context=context))
            row["source_sha256"] = hashlib.sha256(source_bytes).hexdigest()
            row["transformed"] = _REDACTED_DERIVATIVE
            if temporary and isinstance(derived, Mapping):
                derived = {**derived, "pseudonym_notice": TEMPORARY_KEY_NOTICE}
            admit_destination(destination)
            text_writer(destination, json.dumps(derived, indent=2, ensure_ascii=False) + "\n")
    else:
        # Not JSON the product can parse and redact as structure: nothing is copied (a customer file is never raw).
        row["customer_safe"] = False
        row["skipped_reason"] = "not_redactable_json"
        return row
    row.update(
        {
            "present": True,
            "path": str(destination),
            "size_bytes": destination.stat().st_size,
            "sha256": _sha256_file(destination),
        }
    )
    return row


def _pack_relative(pack_dir: Path, path: str | Path) -> str:
    try:
        return str(Path(path).relative_to(pack_dir))
    except ValueError:
        return str(path)


def _pack_file_path(pack_dir: Path, manifest_output_dir: Path, value: Any) -> Path | None:
    """Where a manifest row's file sits in the pack now.

    Packs write pack-relative paths (``handoff.md``) with ``output_dir`` ``.``. Packs written before that
    carry the paths as the writer was given them, absolute or relative to its working directory; they are
    re-rooted on ``pack_dir`` so a pack that was moved still verifies.
    """
    if not value or "\0" in str(value):
        return None
    path = Path(str(value))
    if ".." in path.parts:
        return None
    if path.is_absolute():
        try:
            return pack_dir / path.relative_to(manifest_output_dir)
        except ValueError:
            return None
    if manifest_output_dir.parts:
        try:
            return pack_dir / path.relative_to(manifest_output_dir)
        except ValueError:
            pass
    return pack_dir / path


def _render_pack_readme(manifest: Mapping[str, Any], *, run_status: str = DATA_NOT_RECORDED) -> str:
    source = _mapping(manifest.get("source"))
    tenant = _mapping(source.get("tenant"))
    validation_summary = _mapping(source.get("validation_summary"))
    safety = _mapping(source.get("safety"))
    quality = _mapping(source.get("quality"))
    counts = _mapping(source.get("counts"))
    reviewer_summary = _mapping(source.get("reviewer_summary"))
    generated = _dict_rows(manifest.get("generated_files"))
    sources = _dict_rows(manifest.get("source_artifacts"))
    included = [_text(row.get("source_path")) for row in sources if row.get("present")]
    has_ce_plus = any(_text(row.get("path")).endswith("ce-plus-practice.md") for row in generated)
    platform = _text(tenant.get("platform")).strip()
    limitation_count = quality.get("coverage_gap_count")
    blocker_count = quality.get("blocker_count")
    stale_count = quality.get("stale_accepted_risk_count")
    lines = [
        "# Auditex Customer Pack",
        "",
        REPORT_DISCLAIMER,
        "",
        f"- Run ID: {_markdown_cell(tenant.get('run_id')) or DATA_NOT_RECORDED}",
        f"- Run date: {_markdown_cell(tenant.get('created_utc')) or DATA_NOT_RECORDED}",
        f"- Provider: {_provider_label(platform) if platform else DATA_NOT_RECORDED}",
        "- Handling: customer pack profile (identifiers masked for sharing)",
        f"- Status: {_markdown_cell(manifest.get('handoff_status'))}",
        f"- Run status: {_markdown_cell(run_status)}",
        f"- Readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}",
        f"- Known limitations: {_markdown_cell(_shown_data(limitation_count, count=True))}; blockers: "
        f"{_markdown_cell(_shown_data(blocker_count, count=True))}; stale accepted risks: "
        f"{_markdown_cell(_shown_data(stale_count, count=True))} (details in `handoff.md`)",
        "",
        "## Verify This Pack First",
        "",
        f"1. Run `{_PACK_VERIFY_COMMAND}` (it needs only this pack, not the original run). It checks that the pack's own "
        "files match their checksums in `checksums.sha256`; this is file verification and is separate from the audit outcome, and separate from the run "
        "integrity line below, which rests on the run's `bundle-hashes.json`.",
        "2. Optional independent check, also needing only this pack: compute the SHA-256 of a file yourself and compare it "
        "with its line in `checksums.sha256`. The pack carries its own checksums, so where origin matters compare the "
        "`digests` that command prints with values you received through a separate channel, or pass them as "
        "`--expect-manifest-sha256`, `--expect-checksums-sha256` and `--expect-pack-manifest-sha256`.",
        "",
        "## Audit Outcome",
        "",
        f"- Tenant: {_markdown_cell(tenant.get('name'))}",
        f"- Platform: {_markdown_cell(tenant.get('platform'))}",
        f"- Validation: {_validation_line(validation_summary)}",
        f"- Validation result file: {_pack_validation_reference(included)}",
        f"- Run integrity: {_markdown_cell(_integrity_line(_mapping(source.get('integrity'))))}",
        *_safety_lines(safety),
        f"- Audit quality: {_markdown_cell(quality.get('audit_plan_status'))}",
        f"- Findings: {_markdown_cell(counts.get('findings'))}",
        *_handoff_call_lines(counts, safety, source.get("selected_collectors") or []),
        f"- Reviewer prove-this rows: {_markdown_cell(_mapping(reviewer_summary.get('counts')).get('prove_this'))}",
        "",
        "## Read These Files",
        "",
        "1. Read `handoff.md`: limitations, blockers and stale accepted risks come before the file inventory.",
        "2. Review `report.md` for the report and reviewer index.",
        "3. Review `api-calls.md`: the declared calls and, where the run has a transport ledger, every Graph request and command the audit log observed, with any call outside the declared set.",
        "4. Review `permissions.md` for required and missing scopes.",
        "5. Review `proof-table.md` for finding-to-evidence rows.",
        *(["6. Review `ce-plus-practice.md` for the CE+ practice run: evidence observed and proof still needed per "
           "Cyber Essentials requirement (not an assessment)."] if has_ce_plus else []),
        "",
        "Commands in `handoff.md` and `report.md` that name the run directory (`auditex report render`, `api-calls`, "
        "`proof-table`, `handoff`) need the original run, which this pack does not contain.",
        "",
        "## Generated Files",
        "",
        "| File | SHA-256 |",
        "| --- | --- |",
    ]
    pack_dir = Path(str(manifest.get("output_dir") or "."))
    for row in generated:
        lines.append(f"| {_markdown_cell(_pack_relative(pack_dir, row.get('path')))} | {_markdown_cell(row.get('sha256'))} |")
    received = [row for row in sources if row.get("present")]
    withheld = [row for row in sources if not row.get("present")]
    lines.extend(["", "## Source Artifacts Received", "",
                  "Redacted derivatives of the run's own files (or, for the hash manifest, a verbatim copy), "
                  "under `source-artifacts/`.", "", "| File | SHA-256 | Purpose |", "| --- | --- | --- |"])
    for row in received:
        file_path = row.get("path") or row.get("source_path")
        lines.append(
            "| " + " | ".join([_markdown_cell(_pack_relative(pack_dir, file_path)), _markdown_cell(row.get("sha256")),
                                _markdown_cell(row.get("purpose"))]) + " |"
        )
    if not received:
        lines.append("|  |  | No run artifacts were copied into this pack. |")
    lines.extend(["", "## Not In This Pack", "", _pack_evidence_note(included)])
    if withheld:
        lines.extend(["", "These run files are unavailable here: they stay with the original run (or were refused), and "
                      "nothing in this pack points to them as files you hold.", "",
                      "| File in the run | Why it is not here | Purpose |", "| --- | --- | --- |"])
        for row in withheld:
            lines.append("| " + " | ".join([
                _markdown_cell(row.get("source_path") or row.get("path")),
                _markdown_cell(row.get("skipped_reason") or "not present in the run"),
                _markdown_cell(row.get("purpose"))]) + " |")
    transformed = [row for row in sources if row.get("transformed")]
    if transformed:
        lines.extend(
            [
                "",
                "The files under `source-artifacts/` are derivatives of the run's own files: `run-manifest.json` has the paths "
                "of the machine that ran the audit made pack-relative and every other JSON file has its tenant identifiers "
                "and free text redacted (the originals stay in the run). `pack-manifest.json` records the SHA-256 of the "
                "run's own file as `source_sha256` (the value `bundle-hashes.json` lists); as copied, each file is covered "
                "by `checksums.sha256`.",
            ]
        )
    return "\n".join(lines) + "\n"


def _write_checksums(pack_dir: Path, rows: list[dict[str, Any]], *, writer: Callable[[Path, str], Any] = write_private_text) -> dict[str, Any]:
    lines = []
    for row in rows:
        digest = row.get("sha256")
        path = row.get("path")
        if digest and path:
            lines.append(f"{digest}  {_pack_relative(pack_dir, path)}")
    lines.sort()
    return _write_text_artifact(pack_dir / "checksums.sha256", "\n".join(lines) + ("\n" if lines else ""), writer=writer)


_PACK_KIND = "auditex_enterprise_handoff_pack"
def _run_path_roots(run_path: Path) -> list[str]:
    """Every spelling of the run directory a payload may carry, longest first."""
    return list(run_path_roots(run_path))


def _scrub_run_path(text: str, roots: list[str]) -> str:
    """Remove the operator's local run path from text: paths below the run become run-relative, the run ``<run-dir>``."""
    return scrub_run_paths(text, roots)


def _pack_safe(value: Any, run_path: Path, *, roots: list[str] | None = None) -> Any:
    """A copy of ``value`` with no absolute path of the operator's machine in it (the pack goes to a customer)."""
    roots = roots if roots is not None else _run_path_roots(run_path)
    if isinstance(value, str):
        return _scrub_run_path(value, roots)
    if isinstance(value, Mapping):
        return {key: _pack_safe(item, run_path, roots=roots) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_pack_safe(item, run_path, roots=roots) for item in value]
    return value


def _pack_payload(payload: Mapping[str, Any], run_path: Path) -> dict[str, Any]:
    safe = _pack_safe(dict(payload), run_path)
    if "run_dir" in safe:
        safe["run_dir"] = run_path.name
    return safe


def _settle_ce_plus_json(payload: Mapping[str, Any], text: str) -> str:
    """The CE+ pack JSON after the final text pass, with the payload's own fixed vocabulary put back
    (``ce_plus.restore_fixed_fields``, walked in the file's own key order); text that no longer parses stays as it is."""
    from .ce_plus import restore_fixed_fields

    try:
        written = json.loads(text)
    except ValueError:
        return text
    return _json(restore_fixed_fields(json.loads(_json(payload)), written)) + "\n"


def _previous_pack_paths(target_dir: Path, previous: Mapping[str, Any]) -> set[str]:
    """Pack-relative POSIX paths the previous pack lists as its own: its manifest's generated files and copied source
    artifacts, the lines of its ``checksums.sha256`` and the manifest itself. An absolute path an earlier version wrote
    counts when it lies in this directory; anything else that is not a plain relative path is ignored."""
    from pathlib import PurePosixPath

    candidates: list[Any] = ["pack-manifest.json"]
    for key in ("generated_files", "source_artifacts"):
        candidates.extend(row.get("path") for row in _dict_rows(previous.get(key)))
    checksums = target_dir / "checksums.sha256"
    if checksums.is_file() and not checksums.is_symlink():
        for line in checksums.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                candidates.append(parts[1].strip())
    roots = [Path(os.path.abspath(target_dir)), target_dir.resolve()]
    known: set[str] = set()
    for path in candidates:
        if not isinstance(path, str) or not path or "\x00" in path:
            continue
        pure = PurePosixPath(path)
        if pure.is_absolute():
            for root in roots:
                try:
                    pure = PurePosixPath(Path(path).relative_to(root).as_posix())
                    break
                except ValueError:
                    continue
            else:
                continue
        if ".." in pure.parts or not pure.parts:
            continue
        known.add(pure.as_posix())
    return known


def _unlisted_pack_items(target_dir: Path, known: set[str]) -> list[str]:
    """Items in ``target_dir`` the previous pack does not list, pack-relative and sorted. A link always counts, a
    folder counts unless it holds a listed file; nothing is followed or changed."""
    from pathlib import PurePosixPath

    folders = {parent.as_posix() for path in known for parent in PurePosixPath(path).parents if parent.parts}
    extra: list[str] = []
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        here = Path(dirpath)
        for name in dirnames:
            relative = (here / name).relative_to(target_dir).as_posix()
            if (here / name).is_symlink() or relative not in folders:
                extra.append(relative)
        dirnames[:] = [name for name in dirnames if (here / name).relative_to(target_dir).as_posix() not in extra]
        for name in filenames:
            relative = (here / name).relative_to(target_dir).as_posix()
            if (here / name).is_symlink() or relative not in known:
                extra.append(relative)
    return sorted(extra)


def _pack_entry_sha256(path: Path) -> str | None:
    """SHA-256 of a regular file reached without following a link, or ``None`` (a link, a folder, unreadable)."""
    import stat

    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


class _PackRebuild:
    """The entries of a previous pack a rebuild may replace or remove, each with the SHA-256 it had when checked.

    A rebuild touches nothing else. Before each write ``admit`` re-reads the destination: a file that was not there
    when the folder was checked, or a listed one whose bytes changed since, is refused and left as it is. After the
    writes ``remove_leftovers`` removes the listed entries the new pack did not rewrite (a source artifact the run
    no longer has, an earlier run's CE+ practice files), each re-verified first, and then any folder of the previous
    pack left empty. Anything that appeared later at a path the new pack does not write stays where it is.
    """

    def __init__(self, target_dir: Path, verified: Mapping[str, str] | None = None) -> None:
        self.target_dir = target_dir
        self.verified = dict(verified or {})
        self.written: set[str] = set()
        self.new: set[str] = set()

    def _relative(self, path: Path) -> str:
        return Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(self.target_dir))).as_posix()

    def _check(self, relative: str) -> bool:
        path = self.target_dir / relative
        if not os.path.lexists(path):
            return False
        if relative not in self.verified:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' appeared in the pack folder after the folder was "
                "checked; it was left as it is. Move it out, or choose a new, empty output folder"
            )
        if _pack_entry_sha256(path) != self.verified[relative]:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' changed after the folder was checked; it was left "
                "as it is. Move it out, or choose a new, empty output folder"
            )

        return True

    def admit(self, path: Path) -> None:
        relative = self._relative(path)
        if relative not in self.written:
            if not self._check(relative):
                self.new.add(relative)
            self.written.add(relative)

    def _write(self, path: Path, data: str | bytes) -> None:
        relative = self._relative(path)
        try:
            if isinstance(data, str):
                write_private_text(path, data, no_clobber=relative in self.new)
            else:
                write_private_bytes(path, data, no_clobber=relative in self.new)
        except FileExistsError:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' appeared in the pack folder after the folder was "
                "checked; it was left as it is. Move it out, or choose a new, empty output folder"
            ) from None

    def withdraw(self, path: Path) -> None:
        """A destination admitted but not written after all: a listed copy there is a leftover again."""
        self.written.discard(self._relative(path))
        self.new.discard(self._relative(path))

    def remove_leftovers(self, still_to_write: Iterable[str] = ()) -> None:
        """Remove the listed entries neither written nor named in ``still_to_write`` (pack-relative paths the
        rebuild writes later, each admitted then)."""
        from pathlib import PurePosixPath

        from azure_tenant_audit.guarded_io import remove_guarded_output

        leftovers = sorted(set(self.verified) - self.written - set(still_to_write))
        for relative in leftovers:
            self._check(relative)
            remove_guarded_output(self.target_dir / relative, field="output-dir")
        folders = {parent for relative in self.verified for parent in PurePosixPath(relative).parents if parent.parts}
        for folder in sorted(folders, key=lambda item: len(item.parts), reverse=True):
            path = self.target_dir / folder.as_posix()
            if path.is_dir() and not path.is_symlink():
                try:
                    path.rmdir()  # only an empty folder goes
                except OSError:
                    pass


def _prepare_pack_directory(target_dir: Path) -> _PackRebuild:
    """Create the pack directory, or reuse one that is empty or holds only a pack written earlier.

    Anything else is refused before anything is changed: files a previous owner left would sit next to the pack's
    own and look like part of it, and a file an operator added to a pack must never be lost to a rebuild. A
    previous pack is reused only when every item in the directory is one its own manifest or checksums list. Nothing
    is removed here: the result names the listed entries with their digests, and the rebuild replaces or removes
    exactly those, each re-verified at that moment (``_PackRebuild``).
    """
    if target_dir.is_symlink() or (target_dir.exists() and not target_dir.is_dir()):
        raise UnsafeRunFileError("output-dir")
    if not target_dir.exists():
        make_private_dirs(target_dir)
        return _PackRebuild(target_dir)
    if not any(target_dir.iterdir()):
        return _PackRebuild(target_dir)
    previous = _mapping(_read_json(target_dir / "pack-manifest.json", {}))
    if previous.get("kind") != _PACK_KIND:
        raise PackOutputError("refusing to write a customer pack: destination holds other files; use a new directory")
    known = _previous_pack_paths(target_dir, previous)
    # Digests first, then the check that nothing else is there: a listed file edited between the two no longer
    # matches its digest, and one that appears after the digests were taken is not a verified entry.
    verified: dict[str, str] = {}
    for relative in sorted(known):
        digest = _pack_entry_sha256(target_dir / relative)
        if digest is not None:
            verified[relative] = digest
    extra = _unlisted_pack_items(target_dir, known)
    if extra:
        more = f" and {len(extra) - 1} more" if len(extra) > 1 else ""
        raise PackOutputError(
            f"refusing to write a customer pack: the existing pack folder holds '{extra[0]}'{more}, which its pack does "
            "not list; nothing was changed. Move that out, or choose a new, empty output folder"
        )
    return _PackRebuild(target_dir, verified)


@guarded_operation
def write_enterprise_handoff_pack(run_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    target_dir = Path(output_dir)
    current_context().bind_run(run_path)

    # Validation reads normalised files too, so discovery must run first.
    redaction = context_for_run(run_path)
    redact_output({}, profile=PROFILE_CUSTOMER_PACK, context=redaction)
    assert_snapshot_stable(run_path, redaction.snapshot)
    handoff_payload = enterprise_handoff(run_path)
    integrity = _mapping(handoff_payload.get("integrity"))
    recomputed = _mapping(_mapping(handoff_payload.get("contract")).get("recomputed"))
    # A pack vouches for the bundle it was built from: refuse one that changed since it was finalized
    # (a link, or an unlisted file where the product reads, counts as a change), and one that does not
    # validate as it stands (whatever validation.json recorded).
    if integrity_failed(integrity):
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {integrity.get('summary')}",
            integrity,
            recomputed if recomputed.get("valid") is False else None,
        )
    if recomputed.get("valid") is False:
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {recomputed.get('summary')}",
            integrity,
            recomputed,
        )
    # The pack needs the hash manifest to verify, and it cannot carry a masked one: refuse now, not after writing.
    hash_manifest = _read_json(run_path / BUNDLE_HASHES_PATH, None, root=run_path)
    if hash_manifest is not None and _redaction_changes_hash_manifest(hash_manifest, run_path, redaction):
        names = [path for path in sorted(listed_artifact_paths(run_path) or ())
                 if redact_output(path, profile=PROFILE_CUSTOMER_PACK, context=redaction) != path]
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {BUNDLE_HASHES_PATH} holds text that is masked for a "
            "customer, and without an unchanged copy of it the pack could never be verified"
            + (f" ({_plural_word(len(names), 'file name')}, first: {names[0]})" if names else "")
            + (". The run name holds an identifier: run the audit again with another --run-name"
               if redact_output(run_id := _mapping(hash_manifest).get("run_id"), profile=PROFILE_CUSTOMER_PACK, context=redaction) != run_id
               else ""),
            integrity,
        )
    # Everything the pack carries is pack-relative, free of the operator's local paths and passes the shared
    # output redaction (customer-pack profile) with the run's pseudonym key, so references stay consistent.
    rebuild = _prepare_pack_directory(target_dir)

    def pack_payload(
        payload: Mapping[str, Any], settle: Callable[[Any, Any], Any] | None = None
    ) -> dict[str, Any]:
        safe = _pack_payload(payload, run_path)
        redacted = redact_output(safe, profile=PROFILE_CUSTOMER_PACK, context=redaction)
        settled = _settle_citations(settle(safe, redacted) if settle is not None else redacted)
        # A keyless run's pack says in each file that its pseudonyms come from a temporary key.
        return {**settled, "pseudonym_notice": TEMPORARY_KEY_NOTICE} if redaction.temporary_key else settled

    handoff_payload = pack_payload(handoff_payload)
    integrity = _mapping(handoff_payload.get("integrity"))
    api_payload = pack_payload(api_call_inventory(run_path))
    permissions_payload = pack_payload(permissions_ledger(run_path))
    proof_payload = pack_payload(proof_table(run_path))
    # The report is redacted as structure under the customer-pack profile before it is rendered (the free-text keys
    # cannot be recognised in Markdown); the shareable preview is never the source of a customer file.
    rendered_report = _pack_safe(
        preview_report(run_dir=str(run_path), format_name="md", profile=PROFILE_CUSTOMER_PACK)["content"], run_path
    )

    def generated_row(name: str, content: str, settle: Callable[[str], str] | None = None) -> dict[str, Any]:
        if name.endswith(".md") and name != "report.md":  # the report carries its own notice (preview_report)
            content = _with_temporary_key_notice(content, "md", redaction)
        rebuild.admit(target_dir / name)
        row = _write_text_artifact(target_dir / name, content, redaction, settle, writer=rebuild._write)
        row["path"] = name
        return row

    generated = [
        generated_row("handoff.json", _json(handoff_payload) + "\n"),
        # The final pass of the pack's report keeps the Google section title, as the preview did.
        generated_row("report.md", rendered_report, lambda text: keep_gws_title(
            rendered_report, text, PROFILE_CUSTOMER_PACK, redaction)),
        generated_row("api-calls.md", render_api_call_inventory_markdown(api_payload)),
        generated_row("api-calls.json", _json(api_payload) + "\n"),
        generated_row("permissions.md", render_permissions_ledger_markdown(permissions_payload)),
        generated_row("permissions.json", _json(permissions_payload) + "\n"),
        generated_row("proof-table.md", render_proof_table_markdown(proof_payload, pack=True)),
        generated_row("proof-table.json", _json(proof_payload) + "\n"),
    ]
    # The CE+ practice run joins the pack only for a run whose report pack carries the Cyber Essentials section. No
    # as-of date: the evidence date is shown and its age reads "not established", so a re-written pack is identical.
    _, report_pack_payload = RunBundle(run_path).report_pack()
    frameworks = _mapping(_mapping(_mapping(report_pack_payload).get("baseline_alignment")).get("frameworks"))
    if isinstance(frameworks.get("cyber_essentials"), Mapping):
        from .ce_plus import restore_fixed_fields

        ce_plus_payload = pack_payload(ce_plus_practice_run(run_path, as_of=None), settle=restore_fixed_fields)
        generated.extend([
            generated_row("ce-plus-practice.md", render_ce_plus_markdown(ce_plus_payload)),
            generated_row(
                "ce-plus-practice.json", _json(ce_plus_payload) + "\n", functools.partial(_settle_ce_plus_json, ce_plus_payload)
            ),
        ])
    source_dir = target_dir / "source-artifacts"
    listed = listed_artifact_paths(run_path)
    source_artifacts = []
    for relative, purpose in _CUSTOMER_SAFE_SOURCE_ARTIFACTS:
        row = _copy_source_artifact(run_path, source_dir, relative, purpose, listed, redaction, admit=rebuild.admit,
                                    text_writer=rebuild._write, bytes_writer=rebuild._write)
        if row.get("path"):
            row["path"] = f"source-artifacts/{relative}"
        else:
            rebuild.withdraw(source_dir / relative)
        source_artifacts.append(row)
    # The handoff names the files this pack really holds, so it is written once the source copies are settled; it keeps
    # its place first in the manifest.
    pack_included = [row["source_path"] for row in source_artifacts if row.get("present") and row.get("source_path")]
    generated.insert(0, generated_row("handoff.md", render_enterprise_handoff_markdown(
        handoff_payload, pack_included=pack_included)))
    # The README, checksums and manifest are written last; the earlier pack's copies stay until each is replaced.
    rebuild.remove_leftovers(still_to_write=("README.md", "checksums.sha256", "pack-manifest.json"))
    manifest = {
        "schema_version": "2026-10-22",
        "kind": _PACK_KIND,
        "path_style": "pack_relative",
        "run_dir": run_path.name,
        "output_dir": ".",
        "handoff_status": handoff_payload.get("handoff_status"),
        "source": {
            "tenant": handoff_payload.get("tenant"),
            "contract": handoff_payload.get("contract"),
            "integrity": integrity,
            "validation_summary": handoff_payload.get("validation_summary"),
            "safety": handoff_payload.get("safety"),
            "quality": handoff_payload.get("quality"),
            "counts": handoff_payload.get("counts"),
            "selected_collectors": handoff_payload.get("selected_collectors"),
            "reviewer_summary": handoff_payload.get("reviewer_summary"),
            "accepted_risks": handoff_payload.get("accepted_risks"),
            "permissions": {
                "counts": permissions_payload.get("counts"),
                "missing_permissions": permissions_payload.get("missing_permissions"),
            },
        },
        "generated_files": generated,
        "source_artifacts": source_artifacts,
    }
    rebuild.admit(target_dir / "README.md")
    readme = _write_text_artifact(
        target_dir / "README.md", _with_temporary_key_notice(
            _render_pack_readme(manifest, run_status=_handoff_run_status(handoff_payload)), "md", redaction), redaction,
        writer=rebuild._write,
    )
    readme["path"] = "README.md"
    manifest["generated_files"].append(readme)
    rebuild.admit(target_dir / "checksums.sha256")
    checksum = _write_checksums(
        target_dir,
        [*manifest["generated_files"], *[row for row in source_artifacts if row.get("present")]],
        writer=rebuild._write,
    )
    checksum["path"] = "checksums.sha256"
    manifest["generated_files"].append(checksum)
    manifest_path = target_dir / "pack-manifest.json"
    manifest["pack_manifest_path"] = "pack-manifest.json"
    assert_snapshot_stable(run_path, redaction.snapshot)
    safe_manifest = _settle_citations(redact_output(manifest, profile=PROFILE_CUSTOMER_PACK, context=redaction))
    # ``verify-pack`` reads these fixed codes, so an account called Handoff or Customer must not rename them.
    safe_manifest["kind"] = _PACK_KIND
    for row, written in zip(safe_manifest["source_artifacts"], source_artifacts, strict=True):
        if "transformed" in written:
            row["transformed"] = written["transformed"]
    notice = {"pseudonym_notice": TEMPORARY_KEY_NOTICE} if redaction.temporary_key else {}
    rebuild.admit(manifest_path)
    rebuild._write(manifest_path, _json({**safe_manifest, **notice}) + "\n")
    harden_tree(target_dir)
    result = redact_output(
        {**safe_manifest, "pack_dir": str(target_dir), "pack_manifest_path": str(manifest_path)},
        profile=PROFILE_CUSTOMER_PACK,
        context=redaction,
    )
    return {**result, **notice}


# What ``pack-manifest.json`` repeats from ``handoff.json`` besides the three blocks with an issue code of their own.
_MANIFEST_HANDOFF_FIELDS = ("tenant", "contract", "safety", "quality", "counts", "selected_collectors", "accepted_risks")


def _bundle_hash_rows(path: Path, *, root: Path | None = None) -> dict[str, str] | None:
    """``path -> sha256`` from a copied ``bundle-hashes.json``, or ``None`` when it is not a hash manifest."""
    payload = _read_json(path, None, root=root)
    rows = payload.get("artifacts") if isinstance(payload, Mapping) else None
    if not isinstance(rows, list):
        return None
    result: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("path"), str) or not isinstance(row.get("sha256"), str):
            return None
        result[row["path"]] = row["sha256"]
    return result


def _issue_value(value: Any) -> Any:
    """A pack's own value as an issue repeats it: text, a finite number or a list of them, never an object whose keys
    would carry the pack's text past the tenant-data fence."""
    if isinstance(value, (str, int)) or (isinstance(value, float) and math.isfinite(value)):
        return value
    if isinstance(value, list):
        return [_issue_value(item) for item in value]
    return str(value)


def _merge_pack_issues(issues: list[dict[str, Any]], pack_path: Path) -> list[dict[str, Any]]:
    """Report each problem once, with pack-relative paths, listing every check that caught it."""
    pack_root = pack_path.resolve()
    pack_spelled = Path(os.path.abspath(pack_path))
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for issue in issues:
        path = issue.get("path")
        if isinstance(path, str) and path:
            try:
                # As spelled first, so a symbolic link is reported where it sits and not as the file it points to.
                issue = {**issue, "path": Path(os.path.abspath(path)).relative_to(pack_spelled).as_posix()}
            except ValueError:
                try:
                    issue = {**issue, "path": Path(path).resolve().relative_to(pack_root).as_posix()}
                except ValueError:
                    pass
        key = (issue.get("code"), issue.get("path"), issue.get("expected"), issue.get("actual"))
        if issue.get("path") is None or key not in merged:
            merged[key if issue.get("path") is not None else (len(merged), id(issue))] = issue
            continue
        existing = merged[key]
        sources = existing.setdefault("sources", [existing["source"]] if existing.get("source") else [])
        if issue.get("source") and issue["source"] not in sources:
            sources.append(issue["source"])
    return list(merged.values())


@guarded_operation
def verify_enterprise_handoff_pack(
    pack_dir: str | Path,
    *,
    expect_manifest_sha256: str | None = None,
    expect_checksums_sha256: str | None = None,
    expect_pack_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Check a customer pack against its own manifest, checksums and copied hash manifest.

    ``expect_manifest_sha256`` is the SHA-256 of the run's ``bundle-hashes.json``, ``expect_checksums_sha256`` that of
    the pack's ``checksums.sha256`` and ``expect_pack_manifest_sha256`` that of its ``pack-manifest.json``, each
    received over a separate channel. The pack carries its own copies of all three, so a pack edited and re-hashed by
    someone who can write to it agrees with itself and only these values (see ``digests`` in the result) can say
    otherwise. ``None`` means that no value was received; anything else that is not a SHA-256, an empty text included,
    is a ``ValueError``, never a check that quietly does not run.
    """
    expected_digests: dict[str, str] = {}
    for field, option, supplied in (
        ("bundle_hashes_sha256", "expect_manifest_sha256", expect_manifest_sha256),
        ("checksums_sha256", "expect_checksums_sha256", expect_checksums_sha256),
        ("pack_manifest_sha256", "expect_pack_manifest_sha256", expect_pack_manifest_sha256),
    ):
        if supplied is None:
            continue
        try:
            expected_digests[field] = normalize_digest(supplied)
        except ValueError:
            raise ValueError(f"{option}: expected a 64-character hexadecimal digest") from None
    pack_path = Path(pack_dir)
    manifest_path = pack_path / "pack-manifest.json"
    manifest = _mapping(_read_json(manifest_path, {}, root=pack_path))
    issues: list[dict[str, Any]] = []
    checked_files: set[str] = set()
    listed_paths: set[Path] = {manifest_path.resolve()}

    def add_issue(code: str, message: str, **details: Any) -> None:
        issue = {"code": code, "message": message}
        issue.update({key: _issue_value(value) for key, value in details.items() if value is not None})
        issues.append(issue)

    def check_file(path: Path | None, expected: str | None, *, source: str) -> None:
        if path is None:
            add_issue("missing_path", "Manifest row has no file path.", source=source)
            return
        checked_files.add(str(path))
        if not path.exists() and not path.is_symlink():
            add_issue("missing_file", "Expected pack file is missing.", path=str(path), source=source)
            return
        if not expected:
            add_issue("missing_expected_hash", "Expected SHA-256 is missing.", path=str(path), source=source)
            return
        actual = _sha256_file(path, root=pack_path)
        if actual != expected:
            add_issue(
                "checksum_mismatch",
                "Pack file SHA-256 does not match the manifest.",
                path=str(path),
                expected=expected,
                actual=actual,
                source=source,
            )

    if not manifest_path.exists():
        add_issue("missing_pack_manifest", "pack-manifest.json is missing.", path=str(manifest_path))
    elif not manifest:
        add_issue("invalid_pack_manifest", "pack-manifest.json is not valid JSON.", path=str(manifest_path))
    elif manifest.get("kind") != "auditex_enterprise_handoff_pack":
        add_issue(
            "invalid_pack_kind",
            "pack-manifest.json is not an Auditex enterprise handoff pack.",
            path=str(manifest_path),
            kind=manifest.get("kind"),
        )

    manifest_output_dir = Path(str(manifest.get("output_dir") or pack_path))
    generated = _dict_rows(manifest.get("generated_files"))
    sources = _dict_rows(manifest.get("source_artifacts"))
    source_payload = _mapping(manifest.get("source"))
    manifest_validation_summary = _mapping(source_payload.get("validation_summary"))
    manifest_reviewer_summary = _mapping(source_payload.get("reviewer_summary"))

    for row in generated:
        generated_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        if generated_file is not None:
            listed_paths.add(generated_file.resolve())
        check_file(
            generated_file,
            _text(row.get("sha256")) or None,
            source=f"manifest.generated:{row.get('name') or row.get('path')}",
        )

    for row in sources:
        if row.get("present") is False:
            continue
        source_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        if source_file is not None:
            listed_paths.add(source_file.resolve())
        check_file(
            source_file,
            _text(row.get("sha256")) or None,
            source=f"manifest.source:{row.get('source_path') or row.get('path')}",
        )

    generated_by_name = {
        str(row.get("name") or Path(str(row.get("path") or "")).name): row
        for row in generated
        if row.get("name") or row.get("path")
    }
    handoff_row = generated_by_name.get("handoff.json")
    handoff_payload = _mapping(
        _read_json(
            _pack_file_path(pack_path, manifest_output_dir, handoff_row.get("path")) if handoff_row else None,
            {},
            root=pack_path,
        )
    )
    # handoff.json has a line in checksums.sha256 and pack-manifest.json has none, so the handoff's figure counts too:
    # setting the manifest's own count to zero does not hide a lapsed acceptance.
    for name, risks in (("handoff.json", _mapping(handoff_payload.get("accepted_risks"))),
                        ("pack-manifest.json", _mapping(source_payload.get("accepted_risks")))):
        stale_count = risks.get("stale_count") or 0
        if not isinstance(stale_count, int):
            add_issue("invalid_accepted_risks", f"{name} accepted_risks stale_count is not a whole number.",
                      path=str(pack_path / name))
            break
        # ``stale_count`` is from the day the pack was written; a waiver can have expired since.
        lapsed = [row for row in _dict_rows(risks.get("accepted_risks")) if has_expired_waiver({"waiver": row})]
        if stale_count > 0 or lapsed:
            add_issue(
                "stale_accepted_risk",
                "Customer pack includes accepted risks whose expiry date has passed.",
                stale_count=max(stale_count, len(lapsed)),
                findings=list(dict.fromkeys(
                    row["id"] for row in [*_dict_rows(risks.get("stale")), *lapsed] if isinstance(row.get("id"), str) and row["id"])),
            )
            break
    if not manifest_validation_summary:
        add_issue(
            "missing_manifest_validation_summary",
            "pack-manifest.json source is missing validation_summary.",
            path=str(manifest_path),
        )
    elif manifest_validation_summary != _mapping(handoff_payload.get("validation_summary")):
        add_issue(
            "invalid_manifest_validation_summary",
            "pack-manifest.json validation_summary does not match handoff.json.",
            path=str(manifest_path),
        )
    manifest_integrity = _mapping(source_payload.get("integrity"))
    if manifest_integrity and manifest_integrity != _mapping(handoff_payload.get("integrity")):
        add_issue(
            "invalid_manifest_integrity",
            "pack-manifest.json integrity does not match handoff.json.",
            path=str(manifest_path),
        )
    if not manifest_reviewer_summary:
        add_issue(
            "missing_manifest_reviewer_summary",
            "pack-manifest.json source is missing reviewer_summary.",
            path=str(manifest_path),
        )
    elif manifest_reviewer_summary != _mapping(handoff_payload.get("reviewer_summary")):
        add_issue(
            "invalid_manifest_reviewer_summary",
            "pack-manifest.json reviewer_summary does not match handoff.json.",
            path=str(manifest_path),
        )
    # The other figures the manifest repeats. A block that the manifest of an earlier version does not have is skipped.
    if handoff_payload:
        permissions_row = generated_by_name.get("permissions.json")
        permissions_payload = _mapping(_read_json(
            _pack_file_path(pack_path, manifest_output_dir, permissions_row.get("path")) if permissions_row else None,
            {},
            root=pack_path,
        ))
        repeated = [
            ("handoff_status", manifest, handoff_payload, "handoff.json"),
            *((field, source_payload, handoff_payload, "handoff.json") for field in _MANIFEST_HANDOFF_FIELDS),
            *((field, _mapping(source_payload.get("permissions")), permissions_payload, "permissions.json")
              for field in ("counts", "missing_permissions")),
        ]
        for field, copied_from, original, name in repeated:
            if field in copied_from and copied_from[field] != original.get(field):
                add_issue(
                    "manifest_source_mismatch",
                    f"pack-manifest.json {field} does not match {name}.",
                    path=str(manifest_path),
                    field=field,
                    helper=name,
                )

    def verify_generated_helper_citations(helper_name: str) -> None:
        row = generated_by_name.get(helper_name)
        if not row:
            return
        helper_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        helper_payload = _mapping(_read_json(helper_file, {}, root=pack_path))
        if "citations" not in helper_payload:
            add_issue(
                "missing_generated_helper_citations",
                f"Generated helper {helper_name} is missing citations.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        citations = _dict_rows(helper_payload.get("citations"))
        citation_summary = _mapping(helper_payload.get("citation_summary"))
        if not citation_summary:
            add_issue(
                "missing_generated_helper_citation_summary",
                f"Generated helper {helper_name} is missing citation_summary.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        expected_summary = build_citation_summary(citations)
        for key in ("citation_count", "artifact_count", "record_key_count", "json_pointer_count", "evidence_missing"):
            if citation_summary.get(key) != expected_summary.get(key):
                add_issue(
                    "invalid_generated_helper_citation_summary",
                    f"Generated helper {helper_name} has a citation_summary that does not match citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    field=key,
                    expected=expected_summary.get(key),
                    actual=citation_summary.get(key),
                )
                return
        if [str(item) for item in citation_summary.get("artifacts") or []] != [str(item) for item in expected_summary.get("artifacts") or []]:
            add_issue(
                "invalid_generated_helper_citation_summary",
                f"Generated helper {helper_name} has citation_summary artifacts that do not match citations.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        if helper_name != "proof-table.json":
            return
        cited_artifacts = {str(citation.get("artifact_path") or "").strip() for citation in citations if str(citation.get("artifact_path") or "").strip()}
        cited_artifact_keys = {
            (
                str(citation.get("artifact_path") or "").strip(),
                str(citation.get("record_key") or "").strip(),
            )
            for citation in citations
            if str(citation.get("artifact_path") or "").strip()
        }
        cited_artifact_json_pointers = {
            (
                str(citation.get("artifact_path") or "").strip(),
                str(citation.get("json_pointer") or "").strip(),
            )
            for citation in citations
            if str(citation.get("artifact_path") or "").strip()
        }
        for proof_row in _dict_rows(helper_payload.get("proof_table")):
            artifact_path = str(proof_row.get("artifact_path") or "").strip()
            if not artifact_path:
                continue
            if artifact_path not in cited_artifacts:
                add_issue(
                    "missing_generated_helper_proof_citation",
                    "Generated helper proof-table.json references an artifact not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return
            record_key = str(proof_row.get("record_key") or "").strip()
            if record_key and (artifact_path, record_key) not in cited_artifact_keys:
                add_issue(
                    "missing_generated_helper_proof_record_key_citation",
                    "Generated helper proof-table.json record_key is not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    record_key=record_key,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return
            json_pointer = str(proof_row.get("json_pointer") or "").strip()
            if json_pointer and (artifact_path, json_pointer) not in cited_artifact_json_pointers:
                add_issue(
                    "missing_generated_helper_proof_json_pointer_citation",
                    "Generated helper proof-table.json json_pointer is not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    json_pointer=json_pointer,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return

    for helper_name in ("handoff.json", "api-calls.json", "permissions.json", "proof-table.json"):
        verify_generated_helper_citations(helper_name)

    report_pack_source = next(
        (
            row
            for row in sources
            if str(row.get("source_path") or row.get("path") or "").endswith("reports/report-pack.json")
        ),
        None,
    )
    if report_pack_source and report_pack_source.get("present") is not False:
        report_pack_file = _pack_file_path(pack_path, manifest_output_dir, report_pack_source.get("path"))
        report_pack_payload = _mapping(_read_json(report_pack_file, {}, root=pack_path))
        citations = _dict_rows(report_pack_payload.get("citations"))
        if not citations:
            add_issue(
                "missing_report_pack_citations",
                "Customer pack source report-pack.json is missing citations.",
                path=str(report_pack_file) if report_pack_file is not None else None,
            )
        citation_summary = _mapping(report_pack_payload.get("citation_summary"))
        if not citation_summary:
            add_issue(
                "missing_report_pack_citation_summary",
                "Customer pack source report-pack.json is missing citation_summary.",
                path=str(report_pack_file) if report_pack_file is not None else None,
            )
        else:
            expected_summary = build_citation_summary(citations)
            for key in ("citation_count", "artifact_count", "record_key_count", "json_pointer_count", "evidence_missing"):
                if citation_summary.get(key) != expected_summary.get(key):
                    add_issue(
                        "invalid_report_pack_citation_summary",
                        "Customer pack source report-pack.json has a citation_summary that does not match citations.",
                        path=str(report_pack_file) if report_pack_file is not None else None,
                        field=key,
                        expected=expected_summary.get(key),
                        actual=citation_summary.get(key),
                    )
                    break
            else:
                if [str(item) for item in citation_summary.get("artifacts") or []] != [str(item) for item in expected_summary.get("artifacts") or []]:
                    add_issue(
                        "invalid_report_pack_citation_summary",
                        "Customer pack source report-pack.json has citation_summary artifacts that do not match citations.",
                        path=str(report_pack_file) if report_pack_file is not None else None,
                    )

        cited_artifacts = {str(row.get("artifact_path") or "").strip() for row in citations if str(row.get("artifact_path") or "").strip()}
        cited_artifact_keys = {
            (
                str(row.get("artifact_path") or "").strip(),
                str(row.get("record_key") or "").strip(),
            )
            for row in citations
            if str(row.get("artifact_path") or "").strip()
        }
        cited_artifact_json_pointers = {
            (
                str(row.get("artifact_path") or "").strip(),
                str(row.get("json_pointer") or "").strip(),
            )
            for row in citations
            if str(row.get("artifact_path") or "").strip()
        }
        for proof_row in _dict_rows(report_pack_payload.get("proof_table")):
            artifact_path = str(proof_row.get("artifact_path") or "").strip()
            if not artifact_path:
                continue
            if artifact_path not in cited_artifacts:
                add_issue(
                    "missing_report_pack_proof_citation",
                    "Customer pack source report-pack.json proof_table references an artifact not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break
            record_key = str(proof_row.get("record_key") or "").strip()
            if record_key and (artifact_path, record_key) not in cited_artifact_keys:
                add_issue(
                    "missing_report_pack_proof_record_key_citation",
                    "Customer pack source report-pack.json proof_table record_key is not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    record_key=record_key,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break
            json_pointer = str(proof_row.get("json_pointer") or "").strip()
            if json_pointer and (artifact_path, json_pointer) not in cited_artifact_json_pointers:
                add_issue(
                    "missing_report_pack_proof_json_pointer_citation",
                    "Customer pack source report-pack.json proof_table json_pointer is not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    json_pointer=json_pointer,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break

    checksum_path = pack_path / "checksums.sha256"
    checksum_line_count = 0
    checksum_files: set[Path] = set()
    try:
        checksum_text = read_run_file(pack_path, "checksums.sha256").decode("utf-8")
    except FileNotFoundError:
        add_issue("missing_checksum_file", "checksums.sha256 is missing.", path=str(checksum_path))
    else:
        for line_number, line in enumerate(checksum_text.splitlines(), start=1):
            text = line.strip()
            if not text:
                continue
            checksum_line_count += 1
            parts = text.split(None, 1)
            if len(parts) != 2:
                add_issue(
                    "invalid_checksum_line",
                    "checksums.sha256 line is not '<sha256>  <path>'.",
                    path=str(checksum_path),
                    line=line_number,
                )
                continue
            expected, relative = parts[0], parts[1].strip()
            relative_path = Path(relative)
            if relative_path.is_absolute():
                add_issue(
                    "absolute_checksum_path",
                    "checksums.sha256 must use paths relative to the pack directory.",
                    path=relative,
                    line=line_number,
                )
                continue
            if ".." in relative_path.parts:
                add_issue(
                    "checksum_path_outside_pack",
                    "checksums.sha256 references a path outside the pack directory.",
                    path=relative,
                    line=line_number,
                )
                continue
            candidate = pack_path / relative_path
            checksum_files.add(candidate.resolve())
            check_file(candidate, expected, source=f"checksums.sha256:{line_number}")
        # The digest of checksums.sha256 is the one a sender passes on, so a file without a line in it is not covered.
        for listed in sorted(listed_paths - checksum_files - {manifest_path.resolve(), checksum_path.resolve()}):
            add_issue(
                "file_not_in_checksums",
                "pack-manifest.json lists a file that has no line in checksums.sha256.",
                path=str(listed),
            )

    if checksum_path.exists():
        listed_paths.add(checksum_path.resolve())

    # The hash manifest the pack carries says what every run artifact was when the run was finalized. The pack's
    # own manifest and checksums sit in the same directory and can be re-hashed together; this cannot, without
    # also changing the manifest digest that was sent separately. It is checked whenever the pack carries it,
    # whatever status the (editable) pack manifest and handoff.json claim: otherwise a pack edited to say its run
    # was "absent" or "mismatch" would skip the one check that the genuine digest makes decisive.
    integrity_status = str(_mapping(source_payload.get("integrity")).get("status") or _mapping(handoff_payload.get("integrity")).get("status") or "")
    bundle_hashes_path = pack_path / "source-artifacts" / "bundle-hashes.json"
    bundle_hashes_sha256 = _sha256_file(bundle_hashes_path, root=pack_path)
    transformed_sources: list[str] = []
    if bundle_hashes_sha256 is None:
        copied_manifest = _mapping(_read_json(pack_path / "source-artifacts" / "run-manifest.json", {}, root=pack_path))
        copied_version = copied_manifest.get("schema_contract_version")
        if integrity_status == "verified":
            add_issue(
                "missing_bundle_hashes",
                "The run was verified against bundle-hashes.json, but the pack carries no copy of it.",
                path=str(bundle_hashes_path),
            )
        elif isinstance(copied_version, str) and copied_version >= BUNDLE_HASHES_SCHEMA_VERSION:
            add_issue(
                "missing_bundle_hashes",
                f"The run was finalized under contract {copied_version}, which writes bundle-hashes.json, "
                "but the pack carries no copy of it.",
                path=str(bundle_hashes_path),
            )
    else:
        if integrity_status != "verified":
            add_issue(
                "source_integrity_status_inconsistent",
                f"The pack carries bundle-hashes.json but its manifest says the run's integrity was "
                f"{integrity_status or 'not recorded'}, not verified.",
                path=str(manifest_path),
                actual=integrity_status or None,
            )
        recorded_digest = _text(
            _mapping(source_payload.get("integrity")).get("manifest_sha256")
            or _mapping(handoff_payload.get("integrity")).get("manifest_sha256")
        )
        if recorded_digest and bundle_hashes_sha256 != recorded_digest:
            add_issue(
                "bundle_hashes_digest_mismatch",
                "source-artifacts/bundle-hashes.json is not the manifest the run was verified against.",
                path=str(bundle_hashes_path),
                expected=recorded_digest,
                actual=bundle_hashes_sha256,
            )
        hash_rows = _bundle_hash_rows(bundle_hashes_path, root=pack_path)
        if hash_rows is None:
            add_issue(
                "invalid_bundle_hashes",
                "source-artifacts/bundle-hashes.json cannot be read as a hash manifest.",
                path=str(bundle_hashes_path),
            )
        else:
            source_root = pack_path / "source-artifacts"
            rows_by_file = {
                file.resolve(): row
                for row in sources
                if (file := _pack_file_path(pack_path, manifest_output_dir, row.get("path"))) is not None
            }
            # Every file under source-artifacts/ is checked, by where it sits and not by what the pack manifest
            # says it is: a copy is the run's artifact only when its bytes are the ones the run was finalized with.
            for current, directories, names in os.walk(str(source_root), followlinks=False):
                directories.sort()
                for name in sorted(names):
                    copied = Path(current) / name
                    if copied.is_symlink() or copied.resolve() not in listed_paths:
                        continue  # a link or an unlisted file is reported as unexpected_file
                    relative = copied.relative_to(source_root).as_posix()
                    if relative == "bundle-hashes.json":
                        continue
                    expected_hash = hash_rows.get(relative)
                    if expected_hash is None:
                        add_issue(
                            "source_artifact_not_in_bundle_hashes",
                            "A copied source artifact is not listed in the pack's bundle-hashes.json.",
                            path=str(copied),
                            source_path=relative,
                        )
                        continue
                    actual_hash = _sha256_file(copied, root=pack_path)
                    if actual_hash == expected_hash:
                        continue
                    row = rows_by_file.get(copied.resolve(), {})
                    if (
                        row.get("transformed") == (_PACK_RELATIVE_PATHS if relative == "run-manifest.json" else _REDACTED_DERIVATIVE)
                        and row.get("source_sha256") == expected_hash
                    ):
                        # The copy is redacted (or has its local paths made pack-relative); the run's own file is the one hashed.
                        # The copy itself is bound only by checksums.sha256 (see --expect-checksums-sha256).
                        transformed_sources.append(relative)
                        continue
                    add_issue(
                        "source_artifact_bundle_hash_mismatch",
                        "A copied source artifact differs from the hash recorded when the run was finalized.",
                        path=str(copied),
                        source_path=relative,
                        expected=expected_hash,
                        actual=actual_hash,
                    )
    # Send these through a separate channel; pass them back as --expect-manifest-sha256, --expect-checksums-sha256 and
    # --expect-pack-manifest-sha256.
    digests = {
        "bundle_hashes_sha256": bundle_hashes_sha256,
        "checksums_sha256": _sha256_file(checksum_path, root=pack_path),
        "pack_manifest_sha256": _sha256_file(manifest_path, root=pack_path),
    }
    for field, label, code in (
        ("bundle_hashes_sha256", "bundle-hashes.json", "expected_manifest_sha256_mismatch"),
        ("checksums_sha256", "checksums.sha256", "expected_checksums_sha256_mismatch"),
        ("pack_manifest_sha256", "pack-manifest.json", "expected_pack_manifest_sha256_mismatch"),
    ):
        if field in expected_digests and digests[field] != expected_digests[field]:
            add_issue(
                code,
                f"The SHA-256 of {label} is not the value that was supplied for it.",
                expected=expected_digests[field],
                actual=digests[field],
            )

    # Nothing may sit in the pack that its manifest does not list: a planted file needs no re-hashing at all.
    if generated or sources:
        for current, directories, names in os.walk(str(pack_path), followlinks=False):
            directories.sort()
            for name in sorted([*directories, *names]):
                candidate = Path(current) / name
                if name == ".DS_Store" or (candidate.is_dir() and not candidate.is_symlink()):
                    continue
                if candidate.is_symlink():
                    add_issue("unexpected_file", "A symbolic link sits in the pack.", path=str(candidate))
                elif candidate.resolve() not in listed_paths:
                    add_issue("unexpected_file", "A file in the pack is not listed in pack-manifest.json.", path=str(candidate))

    notices: list[str] = []
    if transformed_sources and not {"checksums_sha256", "pack_manifest_sha256"} & expected_digests.keys():
        notices.append(
            "The copies under source-artifacts/ are derivatives that bundle-hashes.json does not cover. Without the SHA-256 "
            "of checksums.sha256 received separately (--expect-checksums-sha256), a copy that was edited and re-hashed is "
            "not detected."
        )

    issues = _merge_pack_issues(issues, pack_path)
    return {
        "pack_dir": str(pack_path),
        "pack_manifest_path": str(manifest_path),
        "valid": not issues,
        "issue_count": len(issues),
        "checked_file_count": len(checked_files),
        "checksum_line_count": checksum_line_count,
        "generated_file_count": len(generated),
        "source_artifact_count": len(sources),
        "source_integrity_status": integrity_status or None,
        # Source artifacts copied redacted or with their local paths made pack-relative: tied to the run's file by
        # ``source_sha256`` and, as copied, covered by ``checksums.sha256`` only.
        "transformed_source_artifacts": transformed_sources,
        "digests": digests,
        # The values received separately that were compared, by the name they have in ``digests``; empty when none was given.
        "expected_digests": {
            field: {"expected": value, "matched": digests[field] == value} for field, value in expected_digests.items()
        },
        "notices": notices,
        "issues": issues,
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


def display_text(value: Any) -> str:
    """Make invisible and directional controls visible in human-readable output.

    A control becomes ``<U+XXXX>``; text that already reads ``<U+`` has its ``<`` written as ``<U+003C>`` first, so a
    label holding the literal marker never renders the same as one holding the control. Other text, including
    ordinary non-ASCII letters, is unchanged.
    """
    def visible(char: str) -> str:
        codepoint = ord(char)
        if (unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}
                or codepoint in {0x115F, 0x3164}
                or 0xFE00 <= codepoint <= 0xFE0F or 0xE0100 <= codepoint <= 0xE01EF):
            return f"<U+{codepoint:04X}>"
        return char
    return "".join(visible(char) for char in _text(value, "").replace("<U+", "<U+003C>U+"))


def _display_data(value: Any) -> Any:
    """Escape strings, keys included, before serialising structured values for a report."""
    if isinstance(value, str):
        return display_text(value)
    if isinstance(value, dict):
        return {display_text(key) if isinstance(key, str) else key: _display_data(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_display_data(item) for item in value]
    return value


# A backslash that would escape the next punctuation character (it could cancel the pipe escape), link brackets and
# the table cell separator.
_MARKDOWN_INLINE_SPECIAL = re.compile(r"\\(?=[!-/:-@\[-`{-~])|[\[\]|]")


def markdown_inline(value: Any) -> str:
    """Untrusted text as one line of Markdown that renders literally (R064, R134).

    Controls and line separators become visible escapes, ``<`` becomes an entity (no raw HTML or autolink can open; a lone ``>`` cannot start
    either, so ``a -> b`` stays readable), link brackets and the table cell separator are backslash-escaped.
    Identifiers (``MS.AAD.1.1v1``, ``identity:global_admin``) stay readable.
    Shared by the report, customer-pack and compare Markdown renderers.
    """
    return _markdown_literal(display_text(value))


def _markdown_literal(text: str) -> str:
    """Markdown escaping only, for text ``display_text`` has already made visible (escaping it twice would double
    the ``<U+003C>`` of a literal marker). An ``&`` that starts an entity is escaped so the text shows as typed; a bare
    ``&`` already renders literally and stays readable."""
    escaped = _MARKDOWN_ENTITY_START.sub("&amp;", _MARKDOWN_INLINE_SPECIAL.sub(lambda match: "\\" + match[0], text.strip()))
    return escaped.replace("<", "&lt;")


_MARKDOWN_ENTITY_START = re.compile(r"&(?=#?[A-Za-z0-9]+;)")


def _markdown_cell(value: Any) -> str:
    return markdown_inline(_text(value, ""))


def _markdown_code(value: Any) -> str:
    """Text as a code span outside a table. Entities and backslashes stay literal in a code span, so only controls are
    made visible, and the fence is one backtick longer than any run of them in the text."""
    text = display_text(value).strip()
    if not text:
        return ""
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _markdown_scalar(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    return _markdown_cell(value)


def _markdown_inline_group(value: Any) -> str:
    """One readable group: a record as ``key: value`` pairs, a list in order, a scalar as itself."""
    if isinstance(value, dict):
        return "; ".join(f"{_markdown_cell(key)}: {_markdown_inline_group(item)}" for key, item in sorted(value.items(), key=lambda pair: str(pair[0])))
    if isinstance(value, list):
        return ", ".join(_markdown_inline_group(item) for item in value)
    return _markdown_scalar(value)


def _markdown_value(value: Any) -> str:
    """A table cell. A nested value is split into readable groups (a record per line, a record's fields as
    ``key: value``) instead of one long JSON string; the underlying JSON and CSV are unchanged."""
    if isinstance(value, (dict, list)):
        if not value:
            return _markdown_literal(json.dumps(value))
        shown = value  # each piece is made visible once, by _markdown_cell
        if isinstance(shown, dict):
            groups = [f"{_markdown_cell(key)}: {_markdown_inline_group(item)}" for key, item in sorted(shown.items(), key=lambda pair: str(pair[0]))]
        elif all(isinstance(item, (dict, list)) for item in shown):
            groups = [_markdown_inline_group(item) for item in shown]
        else:
            groups = [_markdown_inline_group(shown)]
        return "<br>".join(groups)
    return _markdown_cell(value)


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+.!|~\-])")
_PUBLIC_ADDRESS_TEXT = re.compile(
    r"(?<![A-Za-z0-9._%+\-])(" + "|".join(re.escape(item) for item in sorted(PUBLIC_ADDRESSES)) + r")(?![A-Za-z0-9\-]|\.[A-Za-z0-9])",
    re.IGNORECASE)


def _markdown_plain(value: Any) -> str:
    """Escape HTML and Markdown control characters in untrusted explainer text."""
    escaped = html.escape(_text(value).replace("\n", " ").replace("\r", " "), quote=False)
    parts = _PUBLIC_ADDRESS_TEXT.split(escaped)
    # Odd items are exact public addresses (kept verbatim so the final redaction pass still recognises
    # them); everything around them is escaped.
    return "".join(part if index % 2 else _MARKDOWN_SPECIAL.sub(r"\\\1", part)
                   for index, part in enumerate(parts))


def _append_local_answer_markdown(lines: list[str], payload: Mapping[str, Any]) -> None:
    """The local answer as Auditex prints it, line for line, every line escaped."""
    text = payload.get("text")
    if not isinstance(text, str) or not text:
        return
    lines.extend(["", "## Local answer", ""])
    for block in text.rstrip("\n").split("\n\n"):
        lines.append("  \n".join(_markdown_plain(line) for line in block.split("\n")))
        lines.append("")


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


def _append_mapping_markdown(lines: list[str], title: str, payload: Mapping[str, Any]) -> None:
    if not payload:
        return
    note = [_SCORE_NOTES[title], ""] if title in _SCORE_NOTES else []
    lines.extend(["", f"## {title}", "", *note, "| Field | Value |", "| --- | --- |"])
    for key in sorted(payload):
        lines.append(f"| {_markdown_cell(key)} | {_markdown_value(payload[key])} |")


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


_FIRST_READER_SOURCE_LIMIT = 5

# One vocabulary for data a human report cannot show as a number: a value the run never recorded, a section the
# reader left out of this report, and a measured zero are three different things and never read alike.
DATA_NOT_INCLUDED = "not included in this report"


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
    """The recorded finding count, else the rows of an included, readable findings source, else None.

    None means the count is unknown: the findings section is excluded, or its source is missing or unreadable, so an
    empty list in the selection is a fallback and not a measurement.
    """
    count = _mapping(selected_sections.get("summary")).get("finding_count")
    if _is_count(count):
        return count
    if findings_available and "findings" in selected_sections:
        return len(_dict_rows(selected_sections.get("findings")))
    return None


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


def _first_reader_evidence_line(selected_sections: Mapping[str, Any]) -> tuple[str, str]:
    """The opening evidence pointer, and what it is evidence for.

    A pointer is tied to the first priority action only when a proof row names that action's finding, and that
    finding is the only one with the id; any other pointer is labelled general coverage evidence, so a reader is
    never led to think an unrelated record proves the action.
    """
    actions, _ = _first_reader_actions(selected_sections)
    finding_id = _text(actions[0].get("id")).strip() if actions else ""
    owners = [row for row in _dict_rows(selected_sections.get("findings")) if _text(row.get("id")).strip() == finding_id]
    if finding_id and len(owners) <= 1:
        for row in _dict_rows(selected_sections.get("proof_table")):
            artifact = _text(row.get("artifact_path")).strip()
            if artifact and _text(row.get("finding_id") or row.get("id")).strip() == finding_id:
                record = _text(row.get("record_key")).strip()
                pointer = f"{artifact}, record {record}" if record else artifact
                return "Evidence", f"supports priority action 1 ({finding_id}): {pointer}"
    pointer = _first_reader_evidence(selected_sections)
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
                        states: Iterable[dict[str, Any]] = ()) -> list[tuple[str, str]]:
    """The first-reader summary as (label, text) pairs, the same wording in every presentation format (W13).

    Status, scope, date, coverage and one evidence pointer come before any action text; a partial run names each
    unavailable source by its exact collector id and the next action. The states follow the evidence-eligibility
    contract: anything but a recorded, complete run is incomplete, and an empty result is clear only from complete
    reads.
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
    if unjudged:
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
        action = (f"restore the read for {names} and run the audit again; until then every rule that depends on it "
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
    label, text = _first_reader_evidence_line(selected_sections)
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
                     integrity_warning: str = "", citations: Iterable[Mapping[str, Any]] = ()) -> str:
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
        *(f"- {label}: {_markdown_cell(text)}" for label, text in _first_reader_lines(selected_sections, "md", findings_available, profile, temporary_key, sampled, unjudged, states)),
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


def _report_limits(findings_available: bool, sampled: list[dict[str, Any]], unjudged: list[dict[str, Any]],
                   heading: Any, integrity: Mapping[str, Any]) -> dict[str, Any]:
    """The top-level fields of a JSON report beside ``sections``: whether the findings could be read, the hash check of
    the run and, only when there are any, the lists cut at a row limit, the policies nobody judged, the assessed ones
    without an explanation and an assessment that could not be used."""
    lists = {"sampled_lists": sampled, "unjudged_policies": unjudged,
             "policies_without_explanation": _unexplained_policies(heading)[0]}
    return {"findings_available": findings_available, "integrity": dict(integrity),
            **({"policy_assessment_unusable": True} if _assessment_unusable(heading) else {}),
            **{key: rows for key, rows in lists.items() if rows}}


def _integrity_warning(integrity: Mapping[str, Any]) -> str:
    """What a report of a run that changed after it was finalized says first ("" for any other run)."""
    if not integrity_failed(integrity):
        return ""
    return (f"The run folder behind this report fails its integrity check: {_text(integrity.get('summary'))} "
            "Do not rely on this report before the cause is known.")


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


# The shared magra-v1 tokens and the report rules that name them, inlined: the page fetches nothing.
_HTML_STYLE = f"<style>\n{report_tokens.report_stylesheet()}</style>"


def _html(value: Any) -> str:
    return html.escape(display_text(value), quote=True)


def _html_lines(value: str) -> str:
    return "\n".join(_html(line) for line in value.split("\n"))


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
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS and css_class == "register" else ""
    css_class = css_class + scroll
    columns: list[str] = []
    for row in rows:
        columns.extend(key for key in row if key not in columns)
    head = "".join(f'<th scope="col">{_html(column)}</th>' for column in columns)
    body = "".join(
        "<tr>" + "".join(f'<td data-label="{_html(column)}">{_value_html(column, row.get(column))}</td>' for column in columns) + "</tr>"
        for row in rows
    )
    return f'<table class="{css_class}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _render_register_section(title: str, payload: Any) -> str:
    """A reader section as a register: records as rows, a mapping as labelled facts, nothing as a named empty state."""
    if isinstance(payload, Mapping):
        return _render_key_values(title, payload)
    if isinstance(payload, list) and payload and all(isinstance(item, Mapping) for item in payload):
        return f"<section><h2>{_html(title)}</h2>{_register_table(payload)}</section>"
    if isinstance(payload, list) and payload:
        return f"<section><h2>{_html(title)}</h2><p>{_value_html('', payload)}</p></section>"
    return f'<section><h2>{_html(title)}</h2><p class="empty">Nothing recorded in this bundle.</p></section>'


def _facts_table(values: Mapping[str, Any]) -> str:
    rows = "".join(f'<tr><th scope="row">{_html(key)}</th><td>{_value_html(str(key), values[key])}</td></tr>'
                   for key in sorted(values, key=str))
    return f'<table class="register register-facts"><tbody>{rows}</tbody></table>'


def _render_key_values(title: str, values: Mapping[str, Any]) -> str:
    if not values:
        return f'<section><h2>{_html(title)}</h2><p class="empty">Nothing recorded in this bundle.</p></section>'
    note = f"<p>{_html(_SCORE_NOTES[title])}</p>" if title in _SCORE_NOTES else ""
    return f"<section><h2>{_html(title)}</h2>{note}{_facts_table(values)}</section>"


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


def _plural_word(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _finding_time(item: Mapping[str, Any]) -> str:
    for key in ("collected_at", "observed_at"):
        value = _text(item.get(key)).strip()
        if value:
            return value
    return ""


def _reference_rows(item: Mapping[str, Any], columns: int) -> list[str]:
    """One subordinate row per evidence reference. Each observation shows its time once: the reference's own
    collection time, else the finding's, else the row says it is not recorded."""
    fallback = _finding_time(item)
    rows = []
    for ref in _dict_rows(item.get("evidence_refs")):
        artifact = _text(ref.get("artifact_path")).strip()
        record = _text(ref.get("record_key"))
        if not (artifact or record.strip()):
            continue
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
    for position, item in sorted(enumerate(rows), key=lambda row: (
            _SEVERITY_RANK.get(_text(row[1].get("severity")).strip().lower(), 99), _text(row[1].get("title")).casefold())):
        refs = [ref for ref in _dict_rows(item.get("evidence_refs"))
                if _text(ref.get("artifact_path")).strip() or _text(ref.get("record_key")).strip()]
        if position in proof_rows:
            # The Proof Table of this report has this finding's group: count its rows and link to them.
            proof = f'<a href="#{_proof_anchor(position)}">{_html(_plural_word(proof_rows[position], "proof row"))}</a>'
        elif item.get("evidence_refs") is None:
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
        block = [
            f'<tr class="finding-row"{marker}>'
            f'<th scope="row">{"".join(identity) or _unavailable("Not recorded")}</th>'
            f"<td>{_cell_or_missing(item.get('severity'), lambda v: _status_word(v, severity=True))}</td>"
            f"<td>{_cell_or_missing(_status_text(item, _disposition_at(item, position, dispositions)), _status_word)}</td>"
            f'<td class="num">{proof}</td></tr>'
        ]
        if text:
            block.append(f'<tr class="finding-text"><td colspan="4">{"".join(text)}</td></tr>')
        block.extend(_reference_rows(item, 4))
        body.append(f'<tbody class="finding">{"".join(block)}</tbody>')
    opening = f'<section id="{anchor}">' if anchor else "<section>"
    if not body:
        return f'{opening}<h2>{_html(title)}</h2><p class="empty">No {_html(title.lower())} recorded in this bundle.</p></section>'
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (
        f'{opening}<h2>{_html(title)}</h2><table class="register register-findings{scroll}"><thead><tr>'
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

    columns: list[tuple[str, Callable[[Mapping[str, Any]], str]]] = []
    if supplied("id"):
        columns.append(("ID", lambda item: _cell_or_missing(item.get("id"), _id_html)))
    if supplied("severity"):
        columns.append(("Severity", lambda item: _cell_or_missing(item.get("severity"), lambda v: _status_word(v, severity=True))))
    if supplied("rule_id"):
        columns.append(("Rule", lambda item: _cell_or_missing(item.get("rule_id"), _id_html)))
    if supplied("status"):
        columns.append(("Status", lambda item: _cell_or_missing(item.get("status"), _status_word)))

    def action(item: Mapping[str, Any]) -> str:
        text = [f'<p class="row-title">{_html(item.get("title"))}</p>'] if item.get("title") not in (None, "") else []
        for label, key in (("Impact", "impact"), ("Remediation", "remediation")):
            if item.get(key) not in (None, ""):
                text.append(f"<p><strong>{label}:</strong> {_html(item.get(key))}</p>")
        return "".join(text) or _unavailable("Not recorded")

    columns.append(("Action", action))
    if any(_scope_html(item) for item in rows):
        columns.append(("Scope", lambda item: _scope_html(item) or _unavailable("Not recorded")))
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
    body = "".join("<tr>" + "".join(f"<td>{render(item)}</td>" for _, render in columns) + "</tr>" for item in rows)
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (f'{opening}<h2>{_html(title)}</h2><table class="register register-actions{scroll}"><thead><tr>{head}'
            f"</tr></thead><tbody>{body}</tbody></table></section>")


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
            f"<th scope=\"row\">{finding}{rule}</th>"
            f"<td>{_cell_or_missing(item.get('proof_status'), _status_word)}</td>"
            f"<td>{source or _unavailable('Not recorded')}</td>"
            f"<td>{keys or _unavailable('Not recorded')}</td>"
            f"<td>{observed or _unavailable('Not recorded')}</td>"
            "</tr>"
        )
    if not body:
        return '<section><h2>Proof Table</h2><p class="empty">No proof rows recorded in this bundle.</p></section>'
    scroll = " register-scroll" if len(rows) > _SCROLL_ROWS else ""
    return (
        f'<section><h2>Proof Table</h2><table class="register register-proof{scroll}"><thead><tr>'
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
    grade = _text(risk.get("grade")).strip()
    return (
        '<dl class="figures" aria-label="Key figures">'
        + _figure("Findings", count, "recorded", included="findings" in selected_sections or "summary" in selected_sections)
        + _figure("Surfaces complete", complete if surfaces else None, f"of {len(surfaces)}")
        + _figure("Unavailable sources", sources, "collector" if sources == 1 else "collectors")
        + _figure("Risk score", score, note=f"Grade: {grade}; higher is worse" if grade else "")
        + "</dl>"
    )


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
                 integrity_warning: str = "") -> str:
    summary = _mapping(selected_sections.get("summary"))
    # Anchors come from relationships settled before masking; a renderer called on its own settles them here.
    links = _link_map(selected_sections) if links is None else links
    status = summary.get("overall_status")
    sections = [
        "<!doctype html>",
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Auditex Report</title>",
        _HTML_STYLE,
        "</head><body><header class=\"band\">",
        "<h1>Auditex Report</h1>",
        f"<p class=\"report-disclaimer\">{_html(REPORT_DISCLAIMER)}</p>",
        "<section class=\"first-reader\"><h2>Read this first</h2><ul>",
        *([f"<li><strong>Integrity:</strong> {_html(integrity_warning)}</li>"] if integrity_warning else []),
        *(f"<li><strong>{_html(label)}:</strong> {_html(text)}</li>" for label, text in _first_reader_lines(selected_sections, "html", findings_available, profile, temporary_key, sampled, unjudged, states)),
        "</ul></section>",
        _render_figures(selected_sections, findings_available=findings_available, states=states),
        "<p class=\"facts\">",
        f"<span><strong>Tenant:</strong> {_html(summary.get('tenant_name') or 'unknown')}</span> ",
        f"<span><strong>Status:</strong> {_status_word(status) if status else _unavailable('unknown')}</span>",
        ' <a href="#findings">Findings register</a>' if "findings" in selected_sections else "",
        "</p></header><main>",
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
        sections.append(_render_actions_table("Next Actions", _dict_rows(selected_sections.get("next_actions"))))
    if "action_plan" in selected_sections:
        sections.append(_render_actions_table("Action Plan", _dict_rows(selected_sections.get("action_plan"))))
    for key, title in (("limitations", "Limitations"), ("blockers", "Blockers")):
        if key in selected_sections:
            sections.append(_render_register_section(title, selected_sections.get(key)))
    if "attack_paths" in selected_sections:
        sections.append(_render_bundle_reference("attack_paths", citations))
    if "summary" in selected_sections:
        sections.append(_render_key_values("Summary", summary))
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
            sections.append(_render_key_values(title, _mapping(selected_sections.get(key))))
    if "reviewer_index" in selected_sections:
        sections.append(_render_register_section("Reviewer Index", selected_sections.get("reviewer_index")))
    if "baseline_alignment" in selected_sections:
        alignment = _mapping(selected_sections.get("baseline_alignment"))
        framework_rows, not_assessed = _framework_rows(alignment), _not_assessed_rows(alignment)
        sections.append(_render_bundle_reference(
            "baseline_alignment", citations,
            (_register_table(framework_rows) if framework_rows else "")
            + (f"<h3>Controls not assessed</h3>{_register_table(not_assessed)}" if not_assessed else "")))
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
        sections.append(_render_register_section("Manifest", selected_sections.get("manifest")))

    sections.append("</main></body></html>\n")
    return "".join(sections)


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
                control_text = ", ".join(markdown_inline(c) for c in controls if markdown_inline(c))
                if control_text:
                    rows.append(f"- **{markdown_inline(framework)}**: {control_text}")
        if rows:
            parts.append("**Mapped controls:**\n\n" + "\n".join(rows))
    references = finding.get("references")
    if isinstance(references, list) and references:
        ref_lines = "\n".join(f"- {markdown_inline(ref)}" for ref in references if markdown_inline(ref))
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


def _run_facts(bundle: Mapping[str, Any], sampled: list[str]) -> dict[str, dict[str, Any]]:
    """What a SARIF or OSCAL export states about its run, whichever sections the reader selected: identity, dates and
    coverage, in the ``manifest`` and ``summary`` shape the two renderers read."""
    manifest = _mapping(bundle.get("manifest"))
    summary = _mapping(_mapping(bundle.get("sections")).get("summary"))
    keys = ("platform", "tenant_name", "run_id", "created_utc", "duration_seconds", "overall_status",
            "surface_coverage", "coverage_gaps")
    return {
        "manifest": {key: manifest[key] for key in (*keys, "schema_contract_version") if key in manifest},
        "summary": {**{key: summary[key] for key in (*keys, "schema_version") if key in summary},
                    "collectors": _collector_states(summary), "sampled_lists": sampled},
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
        evidence = [
            {
                key: ref[key]
                for key in ("artifact_path", "record_key", "json_pointer", "content_hash", "resolved")
                if ref.get(key) not in (None, "")
            }
            for ref in _dict_rows(finding.get("evidence_refs"))
        ]
        if evidence:
            result_entry["properties"]["auditex.evidence"] = evidence[:_EXPORT_EVIDENCE_LIMIT]
        if len(evidence) > _EXPORT_EVIDENCE_LIMIT:
            result_entry["properties"]["auditex.evidence_total"] = len(evidence)
        results.append(result_entry)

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
                        **({"toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": _sarif_message(coverage_text)}}
                        ]} if coverage_text else {}),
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


def _oscal_evidence(refs: Any) -> list[dict[str, Any]]:
    """``relevant-evidence`` for an observation: where in the bundle the finding's records are, one row each."""
    from urllib.parse import quote

    evidence: list[dict[str, Any]] = []
    for ref in refs if isinstance(refs, list) else []:
        if not isinstance(ref, Mapping) or not _text(ref.get("artifact_path")).strip():
            continue
        href = quote(_text(ref.get("artifact_path")).strip(), safe="/")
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
    return evidence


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
        evidence_times = sorted(
            stamp
            for stamp in (
                _oscal_timestamp(ref.get("collected_at"))
                for ref in (evidence_refs if isinstance(evidence_refs, list) else [])
                if isinstance(ref, Mapping)
            )
            if stamp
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
            "collected": evidence_times[0] if evidence_times else collected,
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
        evidence = _oscal_evidence(finding.get("evidence_refs"))
        if evidence:
            observation["relevant-evidence"] = evidence[:_EXPORT_EVIDENCE_LIMIT]
        if len(evidence) > _EXPORT_EVIDENCE_LIMIT:
            observation["props"].extend(_oscal_props(("auditex.evidence_total", str(len(evidence)))))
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
    if coverage_text:
        result["remarks"] = markdown_inline(coverage_text)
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


def _with_unmatched_names_note(content: str, format_name: str, context: RedactionContext) -> str:
    """Shareable HTML and Markdown reports state, in one fixed line, how many directory people have a name spelling
    that cannot be masked safely in free text (``output_redaction.unmatched_names_note``); other formats are unchanged."""
    note = unmatched_names_note(context)
    if not note or format_name not in {"html", "md"}:
        return content
    if format_name == "md":
        return content.rstrip("\n") + "\n\n" + note + "\n"
    paragraph = f'<p class="name-masking-note">{html.escape(note)}</p>\n'
    cut = content.rfind("</body>")
    return content[:cut] + paragraph + content[cut:] if cut != -1 else content + paragraph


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
        cut = content.rfind("</body>")
        return content[:cut] + paragraph + content[cut:] if cut != -1 else content + paragraph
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
    bundle = load_report_bundle(run_dir, shareable=profile != PROFILE_LOCAL, evidence=evidence)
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
    notes = _export_notes(bundle, sampled, unjudged)
    run_facts = _run_facts(bundle, sampled)
    run_path = Path(run_dir)
    citations, evidence_missing = _preview_section_citations(
        run_path=run_path,
        bundle=RunBundle(run_path),
        selected_sections=selected,
    )
    _, pack_data = RunBundle(run_path).report_pack()
    _, finding_data = RunBundle(run_path).findings()
    pack_findings = _mapping(pack_data).get("findings")
    if isinstance(finding_data, Mapping):
        finding_data = finding_data.get("findings")
    findings_available = (isinstance(pack_findings, list) and all(isinstance(row, Mapping) for row in pack_findings)) or (
        isinstance(finding_data, list) and all(isinstance(row, Mapping) for row in finding_data)
    )
    unreadable = RunBundle(run_path).unreadable_finding_source()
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
    manifest = RunBundle(run_path).manifest()
    ids = legacy_google_customer_ids(manifest)
    renderers = {
        "json": functools.partial(_render_json, limits=_report_limits(
            findings_available, sampled_rows, bundle["unjudged_policies"], heading, integrity)),
        "md": functools.partial(_render_markdown, policy_heading=heading, findings_available=findings_available,
                                profile=profile, sampled=sampled, unjudged=unjudged, states=states,
                                dispositions=dispositions, integrity_warning=integrity_warning),
        "csv": functools.partial(_render_csv, notes=notes, dispositions=dispositions),
        "html": functools.partial(_render_html, policy_heading=heading, findings_available=findings_available,
                                  links=links, profile=profile, sampled=sampled, unjudged=unjudged, states=states,
                                  dispositions=dispositions, integrity_warning=integrity_warning),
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
