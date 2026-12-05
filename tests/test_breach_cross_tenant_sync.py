"""Inbound partner policy evidence, Entra audit correlation and the bundle contract."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import breach, cli
from azure_tenant_audit.breach.cross_tenant_sync import coverage
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.output_redaction import redact_payload
from azure_tenant_audit.waivers import apply_waivers

AS_OF = datetime(2026, 11, 11, 12, tzinfo=UTC)
OLD = "11111111-1111-1111-1111-111111111111"
NEW = "22222222-2222-2222-2222-222222222222"
OTHER = "33333333-3333-3333-3333-333333333333"
ACTIVITY = "Add a partner to cross-tenant access setting"
RULE = "breach.cross_tenant_sync_inbound"
SECTION = "cross_tenant_sync_objects"


def _cross_tenant(rows: list[Any], *tenant_ids: str, truncated: bool = False) -> dict:
    return {
        "partnerConfigurations": {"value": [{"tenant_id": tenant_id} for tenant_id in tenant_ids]},
        "partnerIdentitySynchronization": {
            "partner_count": len(tenant_ids), "collection_truncated": truncated, "value": rows,
        },
    }


def _read(tenant_id: str, allowed: Any) -> dict:
    return {"tenant_id": tenant_id, "read_status": "read", "is_sync_allowed": allowed}


def _event(
    tenant_id: str = NEW, *, date: str = "2026-11-08T00:00:00Z", result: str = "success", event_id: str = "partner-added",
) -> dict:
    # The target resource is the policy, not the added partner. See Microsoft's cross-tenant monitoring example.
    return {
        "id": event_id, "activityDisplayName": ACTIVITY, "category": "CrossTenantAccessSettings",
        "activityDateTime": date, "result": result,
        "targetResources": [{"id": OTHER, "modifiedProperties": [{"displayName": "tenantId", "newValue": json.dumps(tenant_id)}]}],
    }


def _audit(*events: dict, stream_status: str = "ok") -> dict:
    return {"breachAudits": {
        "window_start": "2026-10-12T12:00:00Z",
        "window_end": "2026-11-11T12:00:00Z",
        "covered_start": "2026-10-12T12:00:00Z",
        "retention_days": 30,
        "activities": [{"activity": ACTIVITY, "status": stream_status, "item_count": len(events)}],
        "value": list(events),
    }}


def _snapshot(cross_tenant: dict, security: dict | None = None) -> dict:
    return build_normalized_snapshot(
        tenant_name="demo", run_id="test",
        collector_payloads={"cross_tenant_access": cross_tenant, "security": security or {}},
    )


def _findings(snapshot: dict, window_days: int = 30) -> list[dict]:
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF, breach_window_days=window_days)
    return [row for row in findings if row["rule_id"] == "breach.cross_tenant_sync_inbound"]


def test_findings_have_stable_partner_ids_and_only_the_recent_partner_is_high() -> None:
    snapshot = _snapshot(_cross_tenant([_read(OLD, True), _read(NEW, True)], OLD, NEW), _audit(
        _event(OLD, date="2026-08-15T09:00:00Z", event_id="older-partner"), _event(),
    ))
    findings = _findings(snapshot)
    assert [(row["id"], row["severity"], row["affected_objects"]) for row in findings] == [
        ("breach:cross_tenant_sync:11111111-1111-1111-1111-111111111111:inbound", "medium", [OLD]),
        ("breach:cross_tenant_sync:22222222-2222-2222-2222-222222222222:inbound", "high", [NEW]),
    ]
    assert findings[1]["category"] == "persistence"
    assert [(ref["artifact_path"], ref["record_key"]) for ref in findings[1]["evidence_refs"]] == [
        ("normalized/cross_tenant_sync_objects.json", "cross_tenant_sync_partner:22222222-2222-2222-2222-222222222222"),
        ("normalized/breach_audit_events.json", "breach_audit_event:partner-added"),
    ]
    assert coverage(snapshot, now=AS_OF, window_days=30) == ({}, {})
    assert [(row["severity"], row["id"]) for row in _findings(snapshot, window_days=2)] == [
        ("medium", findings[0]["id"]), ("medium", findings[1]["id"]),
    ]
    waived = apply_waivers(findings, [{"finding_id": "breach:cross_tenant_sync:22222222-2222-2222-2222-222222222222:inbound"}])
    assert [row["status"] for row in waived] == ["open", "accepted_risk"]


@pytest.mark.parametrize("event", [
    _event(OTHER),
    _event(result="failure"),
    _event(result=""),
    _event(date="2026-11-11T12:00:01Z"),
    _event(date="yesterday"),
    {**_event(), "targetResources": [{"id": NEW}]},
    {**_event(), "targetResources": [{"id": NEW, "modifiedProperties": [{"displayName": "tenantId", "newValue": None}]}]},
    {**_event(), "targetResources": [{"id": NEW, "modifiedProperties": [*_event()["targetResources"][0]["modifiedProperties"],
                                                                      {"displayName": "tenantId", "newValue": OTHER}]}]},
])
def test_unrelated_failed_out_of_window_or_unreadable_events_do_not_raise_severity(event: dict) -> None:
    snapshot = _snapshot(_cross_tenant([_read(NEW, True)], NEW), _audit(event))
    assert [row["severity"] for row in _findings(snapshot)] == ["medium"]


def test_audit_read_only_enriches_a_positive_policy_read() -> None:
    data = _cross_tenant([_read(NEW, True)], NEW)
    for security in ({}, _audit(_event(), stream_status="failed")):
        snapshot = _snapshot(data, security)
        assert [row["severity"] for row in _findings(snapshot)] == ["medium"]
        assert coverage(snapshot, now=AS_OF, window_days=30) == ({}, {RULE: "sync_partner_audit_unreadable"})
    partial = _snapshot(data, _audit(_event(), stream_status="partial"))
    assert [row["severity"] for row in _findings(partial)] == ["high"]
    assert coverage(partial, now=AS_OF, window_days=30) == ({}, {RULE: "sync_partner_audit_incomplete"})
    disabled = _snapshot(_cross_tenant([_read(NEW, False)], NEW))
    assert _findings(disabled) == []
    assert coverage(disabled, now=AS_OF, window_days=30) == ({}, {})


@pytest.mark.parametrize(("rows", "reason"), [
    ([{"tenant_id": NEW, "read_status": "insufficient_permissions"}], "insufficient_permissions"),
    ([{"tenant_id": NEW, "read_status": "resource_not_found"}], "resource_not_found"),
    ([{"tenant_id": NEW, "read_status": "throttled"}], "throttled"),
    ([{"tenant_id": NEW, "read_status": "read_failed"}], "read_failed"),
    ([{"tenant_id": NEW, "read_status": "read"}], "malformed_response"),
    ([_read(NEW, None)], "malformed_response"),
    ([_read(NEW, 0)], "malformed_response"),
    ([_read(NEW, "false")], "malformed_response"),
    ([{"tenant_id": NEW, "read_status": None, "is_sync_allowed": True}], "malformed_response"),
    ([{"tenant_id": NEW, "read_status": "resource_not_found", "is_sync_allowed": True}], "malformed_response"),
    ([_read(OTHER, True)], "malformed_response"),
    ([_read(NEW, True), _read(NEW, False)], "malformed_response"),
    ([], "malformed_response"),
])
def test_unknown_partner_states_are_not_assessed(rows: list[dict], reason: str) -> None:
    snapshot = _snapshot(_cross_tenant(rows, NEW))
    assert _findings(snapshot) == []
    assert coverage(snapshot, now=AS_OF, window_days=30) == ({RULE: reason}, {})


@pytest.mark.parametrize("patch", [
    {"partner_count": False}, {"partner_count": None}, {"partner_count": "1"}, {"partner_count": 2},
    {"collection_truncated": "false"}, {"collection_truncated": None}, {"collection_truncated": True},
    {"value": {}}, {"value": None}, {"error": "untrusted provider error"},
    {"error_class": ["malformed_response"]}, {"error_class": "untrusted_error_code"},
])
def test_malformed_read_envelope_does_not_allow_a_finding(patch: dict) -> None:
    data = _cross_tenant([_read(NEW, True)], NEW)
    data["partnerIdentitySynchronization"].update(patch)
    snapshot = _snapshot(data)
    assert _findings(snapshot) == []
    assert coverage(snapshot, now=AS_OF, window_days=30) == ({RULE: "malformed_response"}, {})


def test_empty_list_is_clear_and_old_bundles_are_unassessed() -> None:
    assert coverage(_snapshot(_cross_tenant([])), now=AS_OF, window_days=30) == ({}, {})
    assert coverage(_snapshot({"partnerConfigurations": {"value": []}}), now=AS_OF, window_days=30) == (
        {RULE: "sync_section_absent"}, {},
    )


def test_other_partners_still_prove_a_finding_when_a_read_fails_or_is_cut() -> None:
    data = _cross_tenant([{"tenant_id": OLD, "read_status": "insufficient_permissions"}, _read(NEW, True)], OLD, NEW)
    snapshot = _snapshot(data, _audit(_event()))
    assert [row["severity"] for row in _findings(snapshot)] == ["high"]
    assert coverage(snapshot, now=AS_OF, window_days=30) == ({RULE: "insufficient_permissions"}, {})
    tenants = [f"10000000-0000-0000-0000-{number:012d}" for number in range(1, 102)]
    data = _cross_tenant([_read(tenant, False) for tenant in tenants[:100]], *tenants, truncated=True)
    snapshot = _snapshot(data)
    assert _findings(snapshot) == []
    assert coverage(snapshot, now=AS_OF, window_days=30) == ({RULE: "sync_fanout_truncated"}, {})
    data["partnerIdentitySynchronization"]["value"][0]["is_sync_allowed"] = True
    assert [row["affected_objects"] for row in _findings(_snapshot(data))] == [["10000000-0000-0000-0000-000000000001"]]


def test_offline_bundle_validates_the_section_and_minimises_policy_and_audit_text(tmp_path: Path) -> None:
    name = "sentinel-name.example"
    cross_tenant = _cross_tenant([_read(OLD, False), {**_read(NEW, True), "displayName": name}], OLD, NEW)
    event = _event()
    # The target ID is optional for this specific activity. The matching property is the UUID.
    event["targetResources"][0].pop("id")
    event["targetResources"][0]["modifiedProperties"][0]["oldValue"] = name
    event["targetResources"][0]["modifiedProperties"].append({"displayName": "unrelated", "newValue": name})
    sample_file = tmp_path / "sample.json"
    sample_file.write_text(json.dumps({"cross_tenant_access": cross_tenant, "security": _audit(event)}), encoding="utf-8")
    rc = cli.main(["--offline", "--sample", str(sample_file), "--tenant-name", "demo", "--run-name", "sync",
                   "--as-of", "2026-11-11", "--out", str(tmp_path)])
    assert rc == 0
    run = tmp_path / "demo-sync"
    validation = json.loads((run / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True and not validation["issues"]
    normalized = json.loads((run / "normalized" / "cross_tenant_sync_objects.json").read_text(encoding="utf-8"))
    state, = [row for row in normalized["records"] if row["kind"] == "cross_tenant_sync_read"]
    partners = [row for row in normalized["records"] if row["kind"] == "cross_tenant_sync_partner"]
    assert (state["kind"], state["state"], state["partner_count"], state["collection_truncated"]) == (
        "cross_tenant_sync_read", "read", 2, False,
    )
    assert [(row["kind"], row["tenant_id"], row["read_status"], row["is_sync_allowed"]) for row in partners] == [
        ("cross_tenant_sync_partner", OLD, "read", False),
        ("cross_tenant_sync_partner", NEW, "read", True),
    ]
    assert not (run / "normalized" / "collection_gaps.json").exists()
    raw = (run / "raw" / "sample_input.json").read_text(encoding="utf-8")
    assert name not in raw
    all_findings = json.loads((run / "findings" / "findings.json").read_text(encoding="utf-8"))
    assert [row["severity"] for row in all_findings if row["rule_id"] == RULE] == ["high"]
    assert NEW not in json.dumps(redact_payload(all_findings, run_dirs=[run]))


def test_unreadable_sync_replay_keeps_the_gap_with_its_own_section(tmp_path: Path) -> None:
    cross_tenant = _cross_tenant([{"tenant_id": NEW, "read_status": "insufficient_permissions"}], NEW)
    sample_file = tmp_path / "sample.json"
    sample_file.write_text(json.dumps({"cross_tenant_access": cross_tenant}), encoding="utf-8")
    assert cli.main(["--offline", "--sample", str(sample_file), "--tenant-name", "demo", "--run-name", "sync",
                     "--as-of", "2026-11-11", "--out", str(tmp_path)]) == 0
    run = tmp_path / "demo-sync"
    validation = json.loads((run / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True and not validation["issues"]
    ledger = json.loads((run / "normalized" / "coverage_ledger.json").read_text(encoding="utf-8"))
    assert next(row for row in ledger["records"] if row["collector"] == "cross_tenant_access")["coverage_status"].startswith("complete")
    gaps = json.loads((run / "normalized" / "collection_gaps.json").read_text(encoding="utf-8"))
    gap = next(row for row in gaps["records"] if row["list"] == "partnerIdentitySynchronization")
    assert (gap["section_scoped"], gap["status"], gap["error_classes"]) == (True, "partial", ["insufficient_permissions"])


def test_catalogue_uses_hygiene_rules_as_context_only() -> None:
    signal = next(row for row in breach.catalogue("m365") if row["id"] == "m365.cross_tenant_sync")
    assert signal["rule_ids"] == ["breach.cross_tenant_sync_inbound"]
    assert signal["supporting_rule_ids"] == [
        "cross_tenant_access.auto_user_consent_inbound_enabled", "cross_tenant_access.partner_inbound_no_mfa",
    ]
