"""The enterprise handoff of a run and its Markdown."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.bundle_integrity import (
    integrity_failed,
    is_post_finalization_output,
)
from azure_tenant_audit.citations import build_citation_summary
from azure_tenant_audit.run_files import UnsafeRunFileError, hash_run_file
from azure_tenant_audit.waivers import accepted_risk_summary

from .collector_scope import run_scope
from .report_ledgers import (
    _REPLAY_BASIS,
    _blocked_collectors_limitation,
    _collector_issue_limitations,
    _handoff_call_lines,
    _observation_basis,
    _pack_evidence_note,
    _permission_limitation,
    _safety_lines,
    _scope_risk_limitation,
    api_call_inventory,
    permissions_ledger,
    proof_table,
)
from .report_reader import _report_date
from .report_render import _offline_live_readiness
from .report_text import (
    DATA_NOT_RECORDED,
    REPORT_DISCLAIMER,
    _citation,
    _dedupe_citations,
    _dict_rows,
    _integrity_summary,
    _is_count,
    _mapping,
    _markdown_cell,
    _markdown_code,
    _plural_word,
    _provider_label,
    _provider_platform,
    _text,
)
from .run_bundle import RunBundle, summarize_recomputed_validation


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
    covered = f"{_plural_word(checked, 'file')} listed" if _is_count(checked) else "coverage not recorded"
    text = f"{status} against bundle-hashes.json ({covered})"
    unlisted = integrity.get("unlisted_count")
    if _is_count(unlisted) and unlisted:
        text += f". The manifest omits {_plural_word(unlisted, 'other file')} in the run."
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
    scope = run_scope(bundle)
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
        _artifact_row(run_path, "ai_context.json", "Bundle context and artifact index for AI tools. It can hold tenant identifiers and personal data."),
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
            **({"access_check_only": True} if scope.probe else {}),
            **({"selected_collector_count": scope.ran, "selectable_collector_count": scope.total} if scope.left_out else {}),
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
        **({"unselected_collectors": list(scope.left_out)} if scope.left_out else {}),
        "blockers": blockers,
        "unsupported_claims": unsupported_claims,
        "findings_source": proof.get("findings_source"),
    }


def _audit_quality(quality: Mapping[str, Any]) -> str:
    """The quality of a run with what it covers: a run of a few collectors is complete only for those."""
    status = _markdown_cell(quality.get("audit_plan_status"))
    if quality.get("access_check_only"):
        return f"{status} (access check only: a probe judges no rule)"
    selected, total = quality.get("selected_collector_count"), quality.get("selectable_collector_count")
    if isinstance(selected, int) and isinstance(total, int) and selected < total:
        return f"{status} for the selected collectors ({selected} of {total})"
    return status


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
_PACK_VERIFY_LINES = (
    "## Verify this pack first",
    "",
    f"1. Run `{_PACK_VERIFY_COMMAND}`. It needs only this pack and checks that the pack's own files match their checksums.",
    "2. To check a file yourself, compare its SHA-256 with the entry in `checksums.sha256`.",
    "3. To confirm the source, compare the printed `digests` with values received through a separate channel. "
    "You can pass those values to `--expect-manifest-sha256`, `--expect-checksums-sha256` and `--expect-pack-manifest-sha256`.",
    "",
    "File verification is separate from the audit outcome. The run integrity check uses the original `bundle-hashes.json`.",
)


def _pack_identity_lines(tenant: Mapping[str, Any]) -> list[str]:
    platform = _text(tenant.get("platform")).strip()
    return [
        f"- Tenant: {_markdown_cell(tenant.get('name')) or DATA_NOT_RECORDED}",
        f"- Provider: {_markdown_cell(_provider_label(platform)) if platform else DATA_NOT_RECORDED}",
        f"- Run ID: {_markdown_cell(tenant.get('run_id')) or DATA_NOT_RECORDED}",
        f"- Run date: {_markdown_cell(_report_date(_text(tenant.get('created_utc')))) or DATA_NOT_RECORDED}",
        "- Handling: customer pack profile (identifiers masked for sharing)",
    ]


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
        *_pack_identity_lines(tenant),
        f"- Evidence: {_pack_evidence_note(included)}",
        f"- Readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}",
        f"- Validation result file: {_pack_validation_reference(included)}",
        "",
        *_PACK_VERIFY_LINES,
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
        *(["", "## Pack summary", ""] if pack else []),
        f"- Run: {_markdown_cell(payload.get('run_dir'))}",
        f"- Status: {_markdown_cell(payload.get('handoff_status'))}"
        + (f" ({_markdown_cell(', '.join(payload.get('status_reasons') or []))})" if payload.get("status_reasons") else ""),
        f"- Run status: {_markdown_cell(_handoff_run_status(payload))}",
        *([] if pack else [f"- Tenant: {_markdown_cell(tenant.get('name'))}",
                           f"- Platform: {_markdown_cell(tenant.get('platform'))}"]),
        f"- Contract valid: {_markdown_cell(_check_text(contract.get('valid'), passed='yes', failed='no'))}",
        f"- Validation: {_validation_line(validation_summary)}",
        f"- Recomputed validation: {_markdown_cell(_check_text(_mapping(contract.get('recomputed')).get('valid')))}",
        f"- Run integrity: {_markdown_cell(_integrity_line(_mapping(payload.get('integrity'))))}",
        *_safety_lines(safety),
        f"- Audit quality: {_audit_quality(quality)}",
        *([f"- Not selected ({len(left_out)}): {_markdown_cell(', '.join(map(str, left_out)))}"]
          if (left_out := payload.get("unselected_collectors")) else []),
        *([] if pack else [f"- Live readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}"]),
        f"- Findings: {_handoff_findings_text(payload, counts)}",
        f"- Proof references across all rules: {_markdown_cell(counts.get('proof_rows'))}"
        f" ({_markdown_cell(counts.get('supported_proof_rows'))} supported). A finding can have several references.",
        f"- Findings with an unsupported reference: {_markdown_cell(quality.get('unsupported_claim_count'))}",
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
            "- The auditor keeps the original run directory.",
        ])
    for key in ("render_report", "api_calls", "proof_table", "handoff"):
        if commands.get(key):
            lines.append(f"- {_markdown_code(commands.get(key))}" + (" (needs the original run)" if pack else ""))
    start_here = _dict_rows(reviewer_summary.get("start_here"))
    if start_here:
        lines.extend(["", "## Review guide", ""])
        for row in start_here:
            lines.append(f"- {_markdown_code(row.get('section'))}: {_markdown_cell(row.get('reason'))}")
    prove_this = _dict_rows(reviewer_summary.get("prove_this"))
    if prove_this:
        lines.extend(["", "## Evidence to check", "", "| Finding | Severity | Proof | Artifact | Record |", "| --- | --- | --- | --- | --- |"])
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
    paths = set(included)
    received = [row for row in artifacts if _text(row.get("path")) in paths]
    withheld = [row for row in artifacts if _text(row.get("path")) not in paths]
    header = ["| Path in the run | Where in this pack | Present in the run | Purpose | Original SHA-256 |",
              "| --- | --- | --- | --- | --- |"]
    lines.extend([
        "", "## Files in this pack", "",
        "The hashes below identify the original run files. To check the masked copies under `source-artifacts/`, "
        "use `checksums.sha256`.",
        "", *header,
    ])
    lines.extend(artifact_row(row, f"source-artifacts/{_text(row.get('path'))}") for row in received)
    if not received:
        lines.append("|  | No run artifacts were copied into this pack. |  |  |  |")
    lines.extend(["", "## Outside this pack", "",
                  "Ask the auditor for any file marked present in the original run.", "", *header])
    lines.extend(artifact_row(row, "not included (original run only)") for row in withheld)
    if not withheld:
        lines.append("|  | Nothing is withheld from the listed artifacts. |  |  |  |")
    return "\n".join(lines) + "\n"
