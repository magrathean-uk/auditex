from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .evidence_gates import build_evidence_gate_summary, capability_status
from .evidence_refs import confidence_for, ref_proof_status, refs_checked

SCHEMA_VERSION = "2026-04-21"

# The surfaces a default audit covers. Collectors that no default profile selects (exchange,
# mailbox_forwarding, app_credentials) are not listed, although the ``full`` preset selects the last two: listing them
# would mark every default run as incomplete.
_EXPECTED_COLLECTORS = {
    "m365": (
        "identity",
        "auth_methods",
        "conditional_access",
        "security",
        "reports_usage",
        "intune",
        "exchange_policy",
        "sharepoint_access",
        "onedrive_posture",
        "app_consent",
        "consent_policy",
        "dns_posture",
    ),
    "google_workspace": (
        "google_directory",
        "google_reports",
        "google_alert_center",
        "google_gmail_settings",
        "google_drive_posture",
        "google_groups_settings",
        "google_calendar_posture",
        "google_devices",
        "google_dns_posture",
    ),
}

_SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_SEVERITY_POINTS = {
    "info": 1,
    "low": 3,
    "medium": 8,
    "high": 15,
    "critical": 25,
}


def _rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item)]


def _gate_reason(collector: str, status: str, missing: list[str], reason: str) -> str:
    if missing:
        return f"{collector}: missing {', '.join(missing)}"
    if reason:
        return f"{collector}: {reason}"
    return f"{collector}: {status}"


def build_audit_autopilot_plan(
    *,
    platform: str,
    selected_collectors: list[str],
    capability_rows: list[dict[str, Any]],
    coverage_gaps: list[dict[str, Any]] | None = None,
    blockers: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    coverage_rows: list[dict[str, Any]] | None = None,
    trust_selected_collectors: list[str] | None = None,
) -> dict[str, Any]:
    platform_key = platform or "m365"
    selected = [str(item) for item in selected_collectors if str(item)]
    gate_summary = build_evidence_gate_summary(
        selected_collectors=selected_collectors if trust_selected_collectors is None else trust_selected_collectors,
        capability_rows=capability_rows,
        coverage_rows=coverage_rows,
    )
    evidence_gates = [dict(row) for row in _rows(gate_summary.get("evidence_gates"))]
    required_scopes = sorted(
        {
            scope
            for row in evidence_gates
            if row.get("collector") in selected
            for scope in _strings(row.get("required_permissions"))
        }
    )
    # Keep the existing quality verdict and its customer reasons based on
    # capability and coverage gaps. Trust counts and gate rows use real reads.
    capability_by_collector = {
        str(row.get("collector") or row.get("name") or ""): row
        for row in _rows(capability_rows)
        if row.get("collector") or row.get("name")
    }
    capability_statuses = [capability_status(capability_by_collector.get(collector)) for collector in selected]
    reasons: list[str] = []
    for collector, status in zip(selected, capability_statuses, strict=False):
        if status != "complete":
            row = capability_by_collector.get(collector)
            reasons.append(
                _gate_reason(
                    collector,
                    status,
                    _strings(row.get("missing_permissions")) if row else [],
                    str(row.get("reason") or "") if row else "not live-verified",
                )
            )

    trusted_count = len(_strings(gate_summary.get("trusted_collectors")))
    blocked_count = len(_strings(gate_summary.get("blocked_collectors")))
    expected = list(_EXPECTED_COLLECTORS.get(platform_key, _EXPECTED_COLLECTORS["m365"]))
    missing_expected = [item for item in expected if item not in selected]
    gap_rows = _rows(coverage_gaps)
    blocker_rows = _rows(blockers)
    finding_rows = _rows(findings)
    for gap in gap_rows:
        message = str(gap.get("message") or gap.get("surface") or "coverage gap")
        reasons.append(f"coverage gap: {message}")
    if not selected or "complete" not in capability_statuses:
        status = "unusable"
        if "No trusted evidence gates completed." not in reasons:
            reasons.insert(0, "No trusted evidence gates completed.")
    elif any(status in {"blocked", "partial", "unverified"} for status in capability_statuses) or gap_rows or blocker_rows:
        status = "partial"
    else:
        status = "complete"

    return {
        "schema_version": SCHEMA_VERSION,
        "platform": platform_key,
        "aim": "auditor_autopilot",
        "selected_collectors": selected,
        "expected_collectors": expected,
        "missing_expected_collectors": missing_expected,
        "required_scopes": required_scopes,
        "evidence_gates": evidence_gates,
        "quality_gate": {
            "status": status,
            "trusted_gate_count": trusted_count,
            "blocked_gate_count": blocked_count,
            "coverage_gap_count": len(gap_rows),
            "blocker_count": len(blocker_rows),
            "finding_count": len(finding_rows),
            "human_reviewer_required": status != "complete",
            "reasons": list(dict.fromkeys(reasons)),
        },
    }


def enrich_findings_for_autopilot(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []
    for item in _rows(findings):
        finding = dict(item)
        refs = _rows(finding.get("evidence_refs"))
        affected = _strings(finding.get("affected_objects"))
        severity = str(finding.get("severity") or "unknown")
        category = str(finding.get("category") or "general")
        if refs_checked(refs):
            # Sealed references say which citations resolve; the builder's own value does not count.
            finding["confidence"] = confidence_for(refs)
        elif "confidence" not in finding:
            finding["confidence"] = "high" if refs else "low"
        if "blast_radius" not in finding:
            if len(affected) == 1:
                scope = "single_object"
            elif len(affected) > 1:
                scope = "multiple_objects"
            elif severity in {"critical", "high"}:
                scope = "tenant_surface"
            else:
                scope = "unknown"
            finding["blast_radius"] = {"scope": scope, "affected_count": len(affected), "affected_objects": affected[:25]}
        if "business_impact" not in finding:
            finding["business_impact"] = _business_impact(category, severity, finding.get("impact"))
        if "false_positive_notes" not in finding:
            finding["false_positive_notes"] = (
                "Confirm the affected objects are still in scope and not covered by an approved exception."
                if affected
                else "Confirm the referenced evidence still reflects current tenant state and scope."
            )
        finding["proof"] = {
            "evidence_count": len(refs),
            "supported_count": sum(1 for ref in refs if ref_proof_status(ref) == "supported"),
            "artifacts": sorted({str(ref.get("artifact_path")) for ref in refs if ref.get("artifact_path")}),
            "record_keys": [str(ref.get("record_key")) for ref in refs if ref.get("record_key")][:25],
        }
        enriched.append(finding)
    return enriched


def _business_impact(category: str, severity: str, existing_impact: Any) -> str:
    impact = str(existing_impact or "").strip()
    if impact:
        return impact
    if category in {"identity", "security"}:
        return f"{severity.title()} identity or security weakness can increase account takeover and privilege abuse risk."
    if category in {"mail", "collaboration", "data_exposure"}:
        return f"{severity.title()} data exposure weakness can increase leakage, forwarding, or broad sharing risk."
    return f"{severity.title()} tenant weakness can reduce audit assurance until remediated or accepted."


def _score_grade(score: int) -> str:
    if score >= 90:
        return "ultimate"
    if score >= 75:
        return "strong"
    if score >= 55:
        return "usable"
    if score >= 35:
        return "weak"
    return "blocked"


# The highest score of a run that is partial or has coverage gaps: "usable", never "strong" or "ultimate".
_INCOMPLETE_RUN_SCORE_LIMIT = 74


def _open_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in _rows(findings) if str(item.get("status") or "open") == "open"]


# Rules that record what the run could not read or establish. They say nothing about the tenant's weaknesses.
_EVIDENCE_GAP_RULES = frozenset(
    {
        "coverage.gap",
        "ca.break_glass_exclusion_unverified",
        "ca.enforcement_unverified",
        "ca.strength_sms_voice_only_unverified",
        "consent_policy.user_consent_unverified",
        "identity.admin_set_unverified",
        "identity.mfa_phone_only_unverified",
        "google.collector_issue",
        "google.evidence_unknown",
        "google.internal_domains_unknown",
    }
)


def is_evidence_gap(finding: Mapping[str, Any]) -> bool:
    """Whether a finding records missing evidence, so that it says neither that a control passed nor that it failed."""
    rule_id = str(finding.get("rule_id") or "")
    return rule_id.startswith("collector.issue.") or rule_id in _EVIDENCE_GAP_RULES


def _open_weaknesses(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Open findings about the tenant, without those that only record an evidence gap."""
    return [item for item in _open_findings(findings) if not is_evidence_gap(item)]


def _severity_points(finding: Mapping[str, Any]) -> int:
    return _SEVERITY_POINTS.get(str(finding.get("severity") or "info").lower(), 1)


def _infer_platform(findings: list[dict[str, Any]]) -> str:
    for finding in _rows(findings):
        rule_id = str(finding.get("rule_id") or "")
        collector = str(finding.get("collector") or "")
        if rule_id.startswith("google.") or collector.startswith("google_"):
            return "google_workspace"
    return "m365"


def completed_collector_count(statuses: list[str]) -> int | None:
    """How many collectors finished (complete, partial or ok) out of their coverage statuses; None when no status
    says anything (empty, or every collector not applicable), so the score falls back to coverage alone."""
    rows = [str(status or "") for status in statuses]
    if not [status for status in rows if status != "not_applicable"]:
        return None
    return sum(1 for status in rows if status == "ok" or status.startswith(("complete", "partial")))


def build_auditor_score(
    *,
    findings: list[dict[str, Any]],
    overall_status: str,
    evidence_paths: list[str],
    coverage_gaps: list[dict[str, Any]] | None = None,
    completed_collectors: int | None = None,
) -> dict[str, Any]:
    """How good the run's evidence is; it says nothing about how secure the tenant is.

    ``completed_collectors`` (when the caller knows it): 0 means no collector finished, which is graded blocked.
    """
    return _build_auditor_score(
        enrich_findings_for_autopilot(findings), overall_status, evidence_paths, coverage_gaps, completed_collectors,
    )


def _build_auditor_score(
    rows: list[dict[str, Any]],
    overall_status: str,
    evidence_paths: list[str],
    coverage_gaps: list[dict[str, Any]] | None,
    completed_collectors: int | None,
) -> dict[str, Any]:
    # A finding that records a failed read always cites its own diagnostic, so it is no sign of good evidence.
    judged = [item for item in rows if not is_evidence_gap(item)]
    total = len(judged)
    evidenced = sum(1 for item in judged if _has_supported_ref(item))
    high_confidence = sum(1 for item in judged if item.get("confidence") == "high")
    unsupported = sum(1 for item in rows if not _has_supported_ref(item))
    gaps = _rows(coverage_gaps)

    coverage = 100 if overall_status == "ok" else 80
    coverage = max(0, coverage - len(gaps) * 15)
    # No findings proves no weakness only as far as the collection reached: with gaps, evidence and confidence
    # are no better than the coverage behind them.
    evidence_depth = int(round((evidenced / total) * 100)) if total else coverage
    finding_confidence = int(round((high_confidence / total) * 100)) if total else coverage
    report_usability = 100 if evidence_paths and (judged or not gaps) else 70
    false_positive_resistance = max(0, 100 - unsupported * 25)
    license_fit = 100
    components = {
        "evidence_depth": evidence_depth,
        "coverage": coverage,
        "finding_confidence": finding_confidence,
        "report_usability": report_usability,
        "false_positive_resistance": false_positive_resistance,
        "license_fit": license_fit,
    }
    score = int(
        round(
            evidence_depth * 0.25
            + coverage * 0.20
            + finding_confidence * 0.20
            + report_usability * 0.15
            + false_positive_resistance * 0.10
            + license_fit * 0.10
        )
    )
    if gaps or overall_status != "ok":
        score = min(score, _INCOMPLETE_RUN_SCORE_LIMIT)
    return {
        "score": score,
        "grade": "blocked" if coverage == 0 or completed_collectors == 0 else _score_grade(score),
        "components": components,
        "finding_count": len(rows),
        "unsupported_claim_count": unsupported,
        "coverage_gap_count": len(gaps),
    }


def _classify_attack_stage(finding: Mapping[str, Any]) -> str | None:
    if str(finding.get("rule_id") or "").startswith("attack_path."):
        # Graph-derived paths are reported on their own, not as keyword stages.
        return None
    text = " ".join(
        str(finding.get(key) or "")
        for key in ("rule_id", "category", "title", "description")
    ).lower()
    if any(token in text for token in ("oauth", "consent", "app_", "application", "credential", "token")):
        return "app_access"
    if any(token in text for token in ("mfa", "2sv", "risky", "identity", "admin")):
        return "identity"
    if any(token in text for token in ("forward", "gmail", "mailbox", "transport", "mail")):
        return "mail_exfiltration"
    if any(token in text for token in ("sharepoint", "onedrive", "drive", "external", "broad", "sharing")):
        return "data_exposure"
    if any(token in text for token in ("dns", "spf", "dkim", "dmarc")):
        return "phishing_resilience"
    return None


def build_attack_paths(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stage_order = ("identity", "app_access", "mail_exfiltration", "data_exposure", "phishing_resilience")
    by_stage: dict[str, list[dict[str, Any]]] = {stage: [] for stage in stage_order}
    for finding in _open_weaknesses(findings):
        stage = _classify_attack_stage(finding)
        if stage:
            by_stage[stage].append(finding)

    chain = [stage for stage in stage_order if by_stage[stage]]
    if len(chain) < 2:
        return []
    # Represent each stage by its most severe finding (stable for ties).
    lead = {
        stage: max(by_stage[stage], key=lambda item: _SEVERITY_RANK.get(str(item.get("severity") or ""), 0))
        for stage in chain
    }
    stage_findings = [
        {
            "stage": stage,
            "finding_id": lead[stage].get("id"),
            "title": lead[stage].get("title"),
            "severity": lead[stage].get("severity"),
        }
        for stage in chain
    ]
    severity_rank = max((_SEVERITY_RANK.get(str(stage["severity"] or ""), 0) for stage in stage_findings), default=0)
    severity_name = next((name for name, rank in _SEVERITY_RANK.items() if rank == severity_rank), "medium")
    return [
        {
            "id": "attack_path:primary",
            "chain": chain,
            "stage_count": len(chain),
            "severity": severity_name,
            "findings": stage_findings,
            "summary": " -> ".join(chain),
            "requires_premium_license": False,
            "requires_live_tenant": False,
        }
    ]


def build_control_simulator(findings: list[dict[str, Any]]) -> dict[str, Any]:
    open_rows = sorted(_open_weaknesses(findings), key=_severity_points, reverse=True)
    current_score = sum(_severity_points(item) for item in open_rows)
    actions: list[dict[str, Any]] = []
    running_score = current_score
    for item in open_rows:
        reduction = _severity_points(item)
        running_score = max(0, running_score - reduction)
        actions.append(
            {
                "id": item.get("id"),
                "title": item.get("title"),
                "severity": item.get("severity"),
                "remediation": item.get("remediation"),
                "estimated_risk_reduction": reduction,
                "simulated_score_after": running_score,
                "requires_write_access": False,
                "execution": "dry_run_only",
            }
        )
    return {
        "current_risk_score": current_score,
        "simulated_best_score": 0 if actions else current_score,
        "actions": actions,
        "requires_live_tenant": False,
    }


def _has_supported_ref(finding: Mapping[str, Any]) -> bool:
    """Whether the finding cites at least one reference that resolves (or has not been checked)."""
    return any(ref_proof_status(ref) == "supported" for ref in _rows(finding.get("evidence_refs")))


def build_report_qa(findings: list[dict[str, Any]], coverage_gaps: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return _build_report_qa(enrich_findings_for_autopilot(findings), coverage_gaps)


def _build_report_qa(rows: list[dict[str, Any]], coverage_gaps: list[dict[str, Any]] | None) -> dict[str, Any]:
    unsupported = [str(item.get("id")) for item in rows if not _has_supported_ref(item)]
    low_confidence = [str(item.get("id")) for item in rows if item.get("confidence") != "high"]
    gaps = _rows(coverage_gaps)
    # No finding about the tenant beside coverage gaps is no evidence at all, not every finding evidenced.
    no_evidence = all(is_evidence_gap(item) for item in rows) and bool(gaps)
    status = "pass"
    if unsupported:
        status = "fail"
    elif low_confidence or gaps:
        status = "warn"
    return {
        "status": status,
        "unsupported_claims": unsupported,
        "low_confidence_findings": low_confidence,
        "coverage_gap_count": len(gaps),
        "checks": {
            "every_finding_has_evidence": not unsupported and not no_evidence,
            "all_findings_high_confidence": not low_confidence and not no_evidence,
            "limitations_declared": all(
                any(str(gap.get(key) or "").strip() for key in ("surface", "message", "collector", "reason"))
                for gap in gaps
            ),
        },
    }


def build_proof_table(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _build_proof_table(enrich_findings_for_autopilot(findings))


def _build_proof_table(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in findings:
        refs = _rows(item.get("evidence_refs"))
        artifacts = (item.get("proof") or {}).get("artifacts", [])
        common = {
            "finding_id": item.get("id"),
            "id": item.get("id"),
            "rule_id": item.get("rule_id"),
            "title": item.get("title"),
            "severity": item.get("severity"),
            "confidence": item.get("confidence"),
            "blast_radius": item.get("blast_radius"),
            "affected_objects": item.get("affected_objects") or [],
            "evidence_count": len(refs),
            "artifacts": list(artifacts) if isinstance(artifacts, list) else [],
        }
        if not refs:
            rows.append({**common, "proof_status": "missing_evidence"})
            continue
        for index, ref in enumerate(refs):
            rows.append(
                {
                    **common,
                    # Resolved citation -> supported; a citation that does not resolve -> unsupported.
                    "proof_status": ref_proof_status(ref),
                    "evidence_ref_index": index,
                    "collector": ref.get("collector") or item.get("collector"),
                    "artifact_path": ref.get("artifact_path"),
                    "artifact_kind": ref.get("artifact_kind"),
                    "record_key": ref.get("record_key"),
                    "json_pointer": ref.get("json_pointer"),
                    "source_name": ref.get("source_name"),
                    "endpoint": ref.get("endpoint"),
                    "response_status": ref.get("response_status"),
                    "collected_at": ref.get("collected_at"),
                    "content_hash": ref.get("content_hash"),
                    "unresolved_reason": ref.get("unresolved_reason"),
                }
            )
    return rows


def _finding_proof_status(statuses: list[str]) -> str:
    """One status for a finding from its proof rows: every row supported, some, or none."""
    if not statuses:
        return "missing_evidence"
    supported = sum(1 for status in statuses if status == "supported")
    if supported == len(statuses):
        return "supported"
    if supported:
        return "partially_supported"
    return statuses[0] if statuses[0] in {"missing_evidence", "unsupported"} else "unsupported"


def _build_reviewer_index(
    *,
    top_findings: list[dict[str, Any]],
    proof_table: list[dict[str, Any]],
    limitations: list[dict[str, Any]],
    report_qa: dict[str, Any],
    blocker_count: int,
) -> dict[str, Any]:
    proof_by_finding: dict[str, dict[str, Any]] = {}
    statuses_by_finding: dict[str, list[str]] = {}
    for row in proof_table:
        finding_id = str(row.get("finding_id") or row.get("id") or "").strip()
        if not finding_id:
            continue
        statuses_by_finding.setdefault(finding_id, []).append(str(row.get("proof_status") or "missing_evidence"))
        if finding_id not in proof_by_finding:
            proof_by_finding[finding_id] = row

    prove_this = []
    for finding in top_findings:
        finding_id = str(finding.get("id") or "").strip()
        if not finding_id:
            continue
        proof = proof_by_finding.get(finding_id, {})
        prove_this.append(
            {
                "finding_id": finding_id,
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "collector": proof.get("collector") or finding.get("collector"),
                "proof_status": _finding_proof_status(statuses_by_finding.get(finding_id, [])),
                "artifact_path": proof.get("artifact_path"),
                "record_key": proof.get("record_key"),
                "json_pointer": proof.get("json_pointer"),
            }
        )

    known_limits = [dict(item) for item in limitations if isinstance(item, Mapping)]
    unsupported_claims = _strings(report_qa.get("unsupported_claims"))
    if unsupported_claims:
        known_limits.append(
            {
                "surface": "proof",
                "status": "unsupported_claim",
                "message": "Some findings do not yet have supporting evidence refs.",
                "finding_ids": unsupported_claims,
            }
        )
    low_confidence = _strings(report_qa.get("low_confidence_findings"))
    if low_confidence:
        known_limits.append(
            {
                "surface": "confidence",
                "status": "low_confidence",
                "message": "Some findings are below high confidence and need extra reviewer care.",
                "finding_ids": low_confidence,
            }
        )
    if blocker_count:
        known_limits.append(
            {
                "surface": "collection",
                "status": "blocked",
                "message": "One or more selected collectors were blocked during collection.",
                "blocker_count": blocker_count,
            }
        )

    return {
        "start_here": [
            {
                "section": "executive_summary",
                "artifact_path": "reports/report-pack.json",
                "reason": "Start with posture, risk, and top open findings.",
            },
            {
                "section": "reviewer_index",
                "artifact_path": "reports/report-pack.json",
                "reason": "Use this index to jump from claims to proof and known limits.",
            },
            {
                "section": "report_qa",
                "artifact_path": "reports/report-pack.json",
                "reason": "Check unsupported claims, confidence, and declared gaps before trusting conclusions.",
            },
            {
                "section": "proof_table",
                "artifact_path": "reports/report-pack.json",
                "reason": "Verify each important claim against exact artifacts and record keys.",
            },
            {
                "section": "limitations",
                "artifact_path": "reports/report-pack.json",
                "reason": "Review blocked or partial surfaces before treating the audit as complete coverage.",
            },
        ],
        "prove_this": prove_this,
        "known_limits": known_limits,
    }


def build_basic_license_intelligence(
    *,
    tenant_name: str,
    platform: str,
    overall_status: str,
    findings: list[dict[str, Any]],
    evidence_paths: list[str],
    coverage_gaps: list[dict[str, Any]] | None = None,
    completed_collectors: int | None = None,
) -> dict[str, Any]:
    return _build_basic_license_intelligence(
        tenant_name=tenant_name, platform=platform, overall_status=overall_status,
        enriched=enrich_findings_for_autopilot(findings), evidence_paths=evidence_paths,
        coverage_gaps=coverage_gaps, completed_collectors=completed_collectors,
    )


def _build_basic_license_intelligence(
    *,
    tenant_name: str,
    platform: str,
    overall_status: str,
    enriched: list[dict[str, Any]],
    evidence_paths: list[str],
    coverage_gaps: list[dict[str, Any]] | None,
    completed_collectors: int | None,
) -> dict[str, Any]:
    return {
        "tenant_name": tenant_name,
        "platform": platform or "m365",
        "license_profile": {
            # Microsoft 365 is read only by the reader app with a certificate (DEC-107).
            "minimum_live_access": "delegated_read_login" if platform == "google_workspace" else "reader_app_certificate",
            "requires_premium_license": False,
            "works_from_saved_bundle": True,
            "supports_synthetic_evidence": True,
            "production_writes": False,
        },
        "auditor_score": _build_auditor_score(enriched, overall_status, evidence_paths, coverage_gaps, completed_collectors),
        "attack_paths": build_attack_paths(enriched),
        "control_simulator": build_control_simulator(enriched),
        "report_qa": _build_report_qa(enriched, coverage_gaps),
        "replay_context": {
            "requires_live_tenant": False,
            "requires_premium_license": False,
            "input": "saved_bundle_or_synthetic_evidence",
            "evidence_paths": list(dict.fromkeys(evidence_paths)),
        },
    }


def build_board_report_sections(
    *,
    tenant_name: str,
    overall_status: str,
    findings: list[dict[str, Any]],
    evidence_paths: list[str],
    blocker_count: int,
    coverage_gaps: list[dict[str, Any]] | None = None,
    completed_collectors: int | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """``platform`` is the run's own; without it the findings decide, and a run without any reads as Microsoft 365."""
    rows = enrich_findings_for_autopilot(findings)
    open_findings = [item for item in rows if str(item.get("status") or "open") == "open"]
    severity_counts: dict[str, int] = {}
    for item in rows:
        key = str(item.get("severity") or "unknown")
        severity_counts[key] = severity_counts.get(key, 0) + 1
    gaps = _rows(coverage_gaps)
    quality = "complete" if overall_status == "ok" and not blocker_count and not gaps else "partial"
    top_findings = sorted(open_findings, key=lambda item: _SEVERITY_RANK.get(str(item.get("severity") or ""), -1), reverse=True)[:5]
    proof_table = _build_proof_table(rows)
    next_actions = [
        {
            "id": item.get("id"),
            "title": item.get("title"),
            "severity": item.get("severity"),
            "category": item.get("category"),
            "remediation": item.get("remediation"),
            "confidence": item.get("confidence"),
            "affected_objects": item.get("affected_objects") or [],
        }
        for item in top_findings
    ]
    limitations = [
        {
            "surface": gap.get("surface"),
            "status": gap.get("status"),
            "message": gap.get("message") or "Coverage gap limits assurance for this surface.",
            "collectors": [row.get("collector") for row in _rows(gap.get("unread_collectors"))] or gap.get("collectors") or [],
        }
        for gap in gaps
    ]
    intelligence = _build_basic_license_intelligence(
        tenant_name=tenant_name,
        platform=platform or _infer_platform(rows),
        overall_status=overall_status,
        enriched=rows,
        evidence_paths=evidence_paths,
        coverage_gaps=gaps,
        completed_collectors=completed_collectors,
    )
    reviewer_index = _build_reviewer_index(
        top_findings=top_findings,
        proof_table=proof_table,
        limitations=limitations,
        report_qa=dict(intelligence.get("report_qa") or {}),
        blocker_count=blocker_count,
    )
    return {
        "findings": rows,
        "executive_summary": {
            "tenant_name": tenant_name,
            "overall_status": overall_status,
            "quality": quality,
            "finding_count": len(rows),
            "open_count": len(open_findings),
            "blocker_count": blocker_count,
            "coverage_gap_count": len(gaps),
            "severity_counts": severity_counts,
            "top_findings": [
                {
                    "id": item.get("id"),
                    "title": item.get("title"),
                    "severity": item.get("severity"),
                    "confidence": item.get("confidence"),
                }
                for item in top_findings
            ],
        },
        "technical_appendix": {
            "evidence_path_count": len(list(dict.fromkeys(evidence_paths))),
            "evidence_paths": list(dict.fromkeys(evidence_paths)),
            "proof_table_count": len(proof_table),
            "data_handling": "read_only_audit_default",
        },
        "reviewer_index": reviewer_index,
        "limitations": limitations,
        "proof_table": proof_table,
        "next_actions": next_actions,
        **{
            key: intelligence[key]
            for key in (
                "license_profile",
                "auditor_score",
                "attack_paths",
                "control_simulator",
                "report_qa",
                "replay_context",
            )
        },
    }
