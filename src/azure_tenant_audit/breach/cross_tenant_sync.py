"""Inbound Entra user synchronisation allowed by a current partner's policy."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from ..tenant_identity import canonical_tenant_uuid
from . import CROSS_TENANT_PARTNER_ADD, register, register_coverage
from ._build import finding, parse_time, records
from .domains import _bounds, _retention, _short_span, _window_record

RULE = "breach.cross_tenant_sync_inbound"
SECTION = "cross_tenant_sync_objects"
AUDIT_SECTION = "breach_audit_events"


def _partner_reads(snapshot: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], str | None]:
    section = snapshot.get(SECTION)
    if section is None:
        return {}, "sync_section_absent"
    rows = section.get("records") if isinstance(section, dict) else None
    if not isinstance(rows, list):
        return {}, "malformed_sync_section"
    states = [row for row in rows if isinstance(row, dict) and row.get("kind") == "cross_tenant_sync_read"]
    if len(states) != 1:
        return {}, "malformed_sync_section"
    state = states[0]
    partner_count = state.get("partner_count")
    if (state.get("state") not in ("read", "not_assessed") or type(partner_count) is not int
            or partner_count < 0 or type(state.get("collection_truncated")) is not bool):
        return {}, "malformed_sync_section"
    saved_reason = state.get("reason")
    reason = None if state["state"] == "read" else (
        saved_reason if isinstance(saved_reason, str) and saved_reason else "sync_read_incomplete"
    )
    if len(rows) - 1 != partner_count and reason is None:
        reason = "incomplete_sync_records"
    by_partner: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row is state:
            continue
        tenant_id = canonical_tenant_uuid(row.get("tenant_id")) if isinstance(row, dict) else None
        if tenant_id is None or row.get("kind") != "cross_tenant_sync_partner" or row.get("id") != tenant_id:
            reason = reason or "malformed_sync_record"
            continue
        by_partner.setdefault(tenant_id, []).append(row)
    allowed: dict[str, dict[str, Any]] = {}
    for tenant_id, matches in by_partner.items():
        row = matches[0]
        if len(matches) != 1 or row.get("read_status") != "read" or type(row.get("is_sync_allowed")) is not bool:
            reason = reason or "sync_partner_unreadable"
        elif row["is_sync_allowed"]:
            allowed[tenant_id] = row
    if state["collection_truncated"]:
        reason = "sync_fanout_truncated"
    return allowed, reason


def _audit_partner(event: dict[str, Any]) -> str | None:
    properties = event.get("modified_properties")
    if not isinstance(properties, list):
        return None
    ids = {
        canonical_tenant_uuid(prop.get("new_value"))
        for prop in properties
        if isinstance(prop, dict) and prop.get("name") == "tenantId"
    }
    return next(iter(ids)) if len(ids) == 1 else None


def _partner_additions(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, dict[str, Any]], str | None]:
    rows = records(snapshot, AUDIT_SECTION) or []
    window = _window_record(rows)
    if window is None or window.get("state") not in ("read", "partial"):
        return {}, "sync_partner_audit_unreadable"
    bounds = _bounds(window)
    covered = parse_time(window.get("covered_start")) if window.get("covered_start") is not None else None
    if bounds is None or (window.get("covered_start") is not None and covered is None):
        return {}, "sync_partner_audit_unreadable"
    streams = window.get("activities")
    matching = [
        stream for stream in (streams if isinstance(streams, list) else ())
        if isinstance(stream, dict) and stream.get("activity") == CROSS_TENANT_PARTNER_ADD
    ]
    if len(matching) != 1 or matching[0].get("status") not in ("ok", "partial"):
        return {}, "sync_partner_audit_unreadable"
    start = max(bounds[0], covered or bounds[0], bounds[1] - timedelta(days=_retention(window)),
                now - timedelta(days=window_days))
    end = min(bounds[1], now)
    reason = None
    short = _short_span(window, window_days=window_days, now=now)
    if short is not None:
        reason = f"audit_span_short:{short}"
    malformed_activities = window.get("malformed_activities")
    if (matching[0]["status"] == "partial" or matching[0].get("collection_truncated")
            or isinstance(malformed_activities, list) and ("" in malformed_activities or CROSS_TENANT_PARTNER_ADD in malformed_activities)):
        reason = reason or "sync_partner_audit_incomplete"
    additions: dict[str, dict[str, Any]] = {}
    for event in rows:
        if event.get("kind") != "breach_audit_event" or event.get("activity_display_name") != CROSS_TENANT_PARTNER_ADD:
            continue
        date = parse_time(event.get("activity_time"))
        if date is None:
            reason = reason or "sync_partner_audit_incomplete"
        elif start <= date <= end:
            result = event.get("result")
            if isinstance(result, str) and result.lower() in {"failure", "timeout"}:
                continue
            partner = _audit_partner(event)
            if not isinstance(result, str) or result.lower() != "success" or partner is None or not event.get("id"):
                reason = reason or "sync_partner_audit_incomplete"
                continue
            additions[partner] = event
    return additions, reason


@register_coverage
def coverage(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> tuple[dict[str, str], dict[str, str]]:
    allowed, gap = _partner_reads(snapshot)
    if gap:
        return {RULE: gap}, {}
    if allowed:
        _, audit_limit = _partner_additions(snapshot, now=now, window_days=window_days)
        if audit_limit:
            return {}, {RULE: audit_limit}
    return {}, {}


@register
def inbound_sync(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    from ..findings import _normalized_evidence_refs

    allowed, _ = _partner_reads(snapshot)
    if not allowed:
        return []
    additions, _ = _partner_additions(snapshot, now=now, window_days=window_days)
    out = []
    for partner, record in allowed.items():
        addition = additions.get(partner)
        row = finding(
            finding_id=f"breach:cross_tenant_sync:{partner}:inbound",
            rule_id=RULE,
            severity="high" if addition else "medium",
            title="Cross-tenant inbound user synchronisation is allowed",
            collector="cross_tenant_access",
            section=SECTION,
            record=record,
            affected=[partner],
            returned_value=True,
        )
        if addition:
            row["evidence_refs"].extend(_normalized_evidence_refs(AUDIT_SECTION, addition, "security"))
        out.append(row)
    return out
