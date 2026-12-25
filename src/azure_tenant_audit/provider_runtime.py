from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .attack_graph import analyze_attack_graph
from .breach import window_days as breach_window_days
from .breach.report import build_breach_sweep, provider_for_platform
from .detection_coverage import SECTION as DETECTION_SECTION
from .detection_coverage import summarize_detection_coverage
from .exposure_lookup import summarize_public_footprint
from .finalize import finalize_bundle_contract, seal_run_findings
from .findings import build_report_pack
from .rule_parameters import release_record

PROVIDER_ADAPTER_VERSION = "2026-05-31"
API_INVENTORY_RECORDER_VERSION = "2026-05-31"


def _optional_fixture_provenance(bundle_metadata: dict[str, Any]) -> dict[str, Any] | None:
    fixture_provenance = bundle_metadata.get("fixture_provenance")
    return dict(fixture_provenance) if isinstance(fixture_provenance, dict) else None


def _attack_graph_for(plan: ProviderFinalizePlan) -> dict[str, Any] | None:
    """Privilege-escalation graph analysis, or None when the run has no directory data."""
    analysis = plan.attack_graph or analyze_attack_graph(plan.normalized_snapshot or {}, now=plan.as_of)
    if not analysis["summary"].get("node_count"):
        return None
    return analysis


def _section_records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]]:
    payload = snapshot.get(section) if isinstance(snapshot, dict) else None
    records = payload.get("records") if isinstance(payload, dict) else None
    return [dict(item) for item in records if isinstance(item, dict)] if isinstance(records, list) else []


@dataclass(frozen=True)
class ProviderFinalizePlan:
    tenant_name: str
    tenant_id: str | None
    executed_by: str
    selected_collectors: list[str]
    overall_status: str
    duration_seconds: float | int
    mode: str
    auditor_profile: str
    plane: str
    findings: list[dict[str, Any]]
    blockers: list[dict[str, Any]]
    evidence_paths: list[str]
    normalized_snapshot: dict[str, dict[str, Any]]
    capability_rows: list[dict[str, Any]]
    coverage_ledger: list[dict[str, Any]]
    privacy: dict[str, Any]
    trust_coverage_rows: list[dict[str, Any]] | None = None
    trust_selected_collectors: list[str] | None = None
    bundle_metadata: dict[str, Any] = field(default_factory=dict)
    run_metadata: dict[str, Any] = field(default_factory=dict)
    # An offline run's --as-of: the instant the attack graph judges credential expiry at. Live runs leave it None.
    as_of: datetime | None = None
    # The analysis the findings were built from, so that the report judges the same graph at the same instant.
    attack_graph: dict[str, Any] | None = None
    # The run's resolved DNS-over-HTTPS endpoint, so data-handling.json names the resolver dns_posture really queried.
    doh_endpoint: str | None = None


def run_outcome(writer: Any, overall_status: str) -> str:
    """How a run ended, for the last line on the console: the coverage gaps are those of the manifest and the report.
    A read that a run skips on purpose is a gap too, although the run keeps the status ``ok``: only one without any gap
    is complete."""
    gaps = len(writer.summary.get("coverage_gaps") or [])
    if overall_status == "partial":
        return f"Partial: {gaps} coverage gap(s)" if gaps else "Partial"
    return f"Finished with {gaps} coverage gap(s)" if gaps else "Complete"


def write_provider_bundle(*, writer: Any, plan: ProviderFinalizePlan) -> dict[str, Any]:
    """Write the report pack and finalise the bundle; returns the finalisation result (its ``validation`` report)."""
    # Every artifact the findings cite is on disk by now; seal the citations before the report is built.
    findings = seal_run_findings(writer, plan.findings)
    window_days = breach_window_days(plan.bundle_metadata.get("rule_parameters"))
    report_pack = build_report_pack(
        tenant_name=plan.tenant_name,
        overall_status=plan.overall_status,
        findings=findings,
        evidence_paths=plan.evidence_paths,
        blocker_count=len(plan.blockers),
        privacy=plan.privacy,
        attack_graph=_attack_graph_for(plan),
        normalized_snapshot=plan.normalized_snapshot,
        coverage_ledger=plan.coverage_ledger,
        breach_window=window_days,
        breach_as_of=plan.as_of,
        platform=plan.bundle_metadata.get("platform"),
    )
    detection_records = _section_records(plan.normalized_snapshot, DETECTION_SECTION)
    if detection_records:
        report_pack["detection_coverage"] = summarize_detection_coverage(detection_records)
    footprint_records = _section_records(plan.normalized_snapshot, "public_footprint_objects")
    if footprint_records:
        report_pack["public_footprint"] = summarize_public_footprint(footprint_records)
    breach_provider = provider_for_platform(plan.bundle_metadata.get("platform"))
    if breach_provider:
        breach_sweep = build_breach_sweep(
            provider=breach_provider,
            findings=findings,
            normalized_snapshot=plan.normalized_snapshot,
            coverage_ledger=plan.coverage_ledger,
            window_days=window_days,
            now=plan.as_of,
        )
        if breach_sweep:
            report_pack["breach_sweep"] = breach_sweep
    fixture_provenance = _optional_fixture_provenance(plan.bundle_metadata)
    if fixture_provenance:
        report_pack["fixture_provenance"] = fixture_provenance
    writer.write_report_pack(report_pack)
    return finalize_bundle_contract(
        writer=writer,
        bundle_metadata={
            **plan.bundle_metadata,
            **release_record(plan.bundle_metadata.get("platform")),
            "tenant_id_requested": plan.tenant_id,
            "executed_by": plan.executed_by,
            "collectors": plan.selected_collectors,
            "overall_status": plan.overall_status,
            "duration_seconds": plan.duration_seconds,
            "mode": plan.mode,
            "auditor_profile": plan.auditor_profile,
            "plane": plan.plane,
            "privacy": plan.privacy,
            "provider_adapter_version": PROVIDER_ADAPTER_VERSION,
            "api_inventory_recorder_version": API_INVENTORY_RECORDER_VERSION,
        },
        run_metadata={
            **plan.run_metadata,
            "tenant_name": plan.tenant_name,
            "tenant_id_requested": plan.tenant_id,
            "run_id": writer.run_id,
            "overall_status": plan.overall_status,
            "auditor_profile": plan.auditor_profile,
            "mode": plan.mode,
            "plane": plan.plane,
            "selected_collectors": plan.selected_collectors,
            "duration_seconds": plan.duration_seconds,
        },
        normalized_snapshot=plan.normalized_snapshot,
        capability_rows=plan.capability_rows,
        coverage_ledger=plan.coverage_ledger,
        blockers=plan.blockers,
        findings=findings,
        trust_coverage_rows=plan.trust_coverage_rows,
        trust_selected_collectors=plan.trust_selected_collectors,
        doh_endpoint=plan.doh_endpoint,
    )
