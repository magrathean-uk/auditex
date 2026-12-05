"""Recent customer-side partner additions from the Entra directory audit log."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from . import register, register_coverage
from ._build import (
    audit_bounds,
    audit_window_record,
    finding,
    parse_time,
    records,
    within_window,
)
from .domains import _short_span

RULE = "breach.partner_added_recent"
SECTION = "breach_audit_events"
PARTNER_SECTION = "cross_tenant_partner_objects"
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
ACTIVITY = "Add partner to company"


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    rows = records(snapshot, SECTION)
    window = audit_window_record(rows) if rows is not None else None
    if window is None:
        return {RULE: "section_absent"}
    if window.get("state") == "not_assessed":
        return {RULE: str(window.get("reason") or "not_assessed")}
    if audit_bounds(window) is None:
        return {RULE: "invalid_window"}
    if window.get("covered_start") is not None and parse_time(window.get("covered_start")) is None:
        return {RULE: "invalid_covered_start"}
    streams = [item for item in window.get("activities") or []
               if isinstance(item, dict) and item.get("activity") == ACTIVITY]
    if not streams:
        return {RULE: "activity_streams_absent"}
    if all(item.get("status") == "failed" for item in streams):
        return {RULE: "activity_read_failed"}
    return {}


def _partials(snapshot: dict[str, Any], window: dict[str, Any]) -> dict[str, str]:
    streams = [item for item in window.get("activities") or []
               if isinstance(item, dict) and item.get("activity") == ACTIVITY]
    if any(item.get("status") != "ok" and not item.get("collection_truncated") for item in streams):
        return {RULE: "activity_read_partial"}
    # The shared helper uses the domains module's activity map; inspect its fields here instead.
    count = window.get("malformed_rows")
    names = window.get("malformed_activities") or [""]
    if isinstance(count, int) and not isinstance(count, bool) and count > 0 and ("" in names or ACTIVITY in names):
        return {RULE: f"malformed_rows:{count}"}
    for event in records(snapshot, SECTION) or []:
        if event.get("kind") == "breach_audit_event" and event.get("activity_display_name") == ACTIVITY:
            result = event.get("result")
            if not isinstance(result, str) or result.lower() not in {"success", "failure", "timeout"}:
                return {RULE: "malformed_event_result"}
    if window.get("collection_truncated") or any(item.get("collection_truncated") for item in streams):
        return {RULE: "collection_truncated"}
    if window.get("state") != "read" and (window.get("state") != "partial" or window.get("error_class")):
        return {RULE: "audit_read_partial"}
    return {}


@register_coverage
def coverage(snapshot: dict[str, Any], *, window_days: int, now: datetime | None = None) -> tuple[dict[str, str], dict[str, str]]:
    missing = gaps(snapshot)
    if missing:
        return missing, {}
    window = audit_window_record(records(snapshot, SECTION) or [])
    assert window is not None
    incomplete = _partials(snapshot, window)
    short = _short_span(window, window_days=window_days, now=now)
    return ({RULE: f"audit_span_short:{short}"} if short is not None else {}), incomplete


def context_rows(snapshot: Mapping[str, Any]) -> list[dict[str, str]]:
    """Point to configured service providers without copying their tenant identifiers into the report."""
    section = snapshot.get(PARTNER_SECTION)
    rows = section.get("records") if isinstance(section, Mapping) else None
    return [
        {
            "artifact_path": f"normalized/{PARTNER_SECTION}.json",
            "json_pointer": f"/records/{index}",
            "message": "service-provider partner configured; this alone does not prove an active GDAP/DAP grant",
        }
        for index, row in enumerate(rows if isinstance(rows, list) else ())
        if isinstance(row, Mapping) and row.get("kind") == "cross_tenant_partner" and row.get("is_service_provider") is True
    ]


@register
def partner_events(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    if gaps(snapshot):
        return []
    out = []
    for event in records(snapshot, SECTION) or []:
        if (event.get("kind") != "breach_audit_event" or not isinstance(event.get("id"), str)
                or not event["id"] or event.get("activity_display_name") != ACTIVITY
                or str(event.get("result") or "").lower() != "success"
                or not within_window(event.get("activity_time"), now=now, window_days=window_days)
                or parse_time(event.get("activity_time")) > now):
            continue
        targets = event.get("target_ids")
        if not isinstance(targets, list) or not targets or not all(isinstance(x, str) and x for x in targets):
            continue
        out.append(finding(finding_id=f"breach:partner:{event['id']}:added", rule_id=RULE, severity="high",
                           title="A partner was added to the tenant", collector="security", section=SECTION,
                           record=event, affected=targets, returned_value=ACTIVITY))
    return out
