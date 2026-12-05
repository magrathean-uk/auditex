"""Customer-side partner addition events."""
from datetime import UTC, datetime

import pytest

from azure_tenant_audit.breach import partners
from azure_tenant_audit.collectors.cross_tenant_access import (
    _normalize_partner_configuration,
)
from azure_tenant_audit.normalize import build_normalized_snapshot

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def snapshot(*events, **overrides):
    raw = {"value": list(events), "window_start": "2026-10-30T00:00:00Z",
           "window_end": "2026-11-29T00:00:00Z", "retention_days": 30,
           "activities": [{"activity": "Add partner to company", "status": "ok"}], **overrides}
    return build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"security": {"breachAudits": raw}})


def event(activity="Add partner to company", time="2026-11-20T00:00:00Z", result="success"):
    return {"id": "e1", "activityDateTime": time, "activityDisplayName": activity, "result": result,
            "targetResources": [{"id": "partner1"}]}


def test_addition_and_traps():
    findings = partners.partner_events(snapshot(event()), now=NOW, window_days=30)
    assert [(f["rule_id"], f["severity"], f["affected_objects"]) for f in findings] == [
        ("breach.partner_added_recent", "high", ["partner1"])]
    for row in (event(time="2026-09-01T00:00:00Z"), event("Remove partner from company"), event(result="failure"), event(time="2026-11-29T01:00:00Z")):
        assert partners.partner_events(snapshot(row), now=NOW, window_days=30) == []
    assert partners.partner_events(snapshot(), now=NOW, window_days=30) == []


def test_gaps_and_short_span():
    assert partners.gaps({}) == {"breach.partner_added_recent": "section_absent"}
    assert partners.gaps(snapshot(activities=[])) == {"breach.partner_added_recent": "activity_streams_absent"}
    assert partners.coverage(snapshot(window_start="2026-11-22T00:00:00Z"), window_days=30, now=NOW) == (
        {"breach.partner_added_recent": "audit_span_short:7"}, {})
    assert partners.coverage(snapshot(activities=[{"activity": "Add partner to company", "status": "partial"}]),
                             window_days=30, now=NOW) == ({}, {"breach.partner_added_recent": "activity_read_partial"})


def test_unreadable_result_is_partial():
    row = event(result=None)
    assert partners.partner_events(snapshot(row), now=NOW, window_days=30) == []
    assert partners.coverage(snapshot(row), window_days=30, now=NOW) == (
        {}, {"breach.partner_added_recent": "malformed_event_result"})


@pytest.mark.parametrize(
    ("flag", "expected"),
    [(True, True), (False, False), ("false", None), ("true", None), (1, None), (0, None), ([], None), ({}, None), (None, None)],
)
def test_service_provider_flag_requires_a_boolean_in_live_collection_and_replay(flag, expected):
    collected = _normalize_partner_configuration({"tenantId": "partner1", "isServiceProvider": flag})
    assert collected["is_service_provider"] is expected
    for item in (collected, {"tenant_id": "partner1", "is_service_provider": flag}, {"tenant_id": "partner2"}):
        snap = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={
            "cross_tenant_access": {"partnerConfigurations": {"value": [item]}},
        })
        (row,) = snap["cross_tenant_partner_objects"]["records"]
        assert row.get("is_service_provider") is (None if item["tenant_id"] == "partner2" else expected)
