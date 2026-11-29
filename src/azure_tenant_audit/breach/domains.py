"""Breach sweep, domains: a federation or authentication change, or a domain added or verified, inside the window.

Answered from ``breach_audit_events`` only (Graph domains carry no creation date): successful directory-audit events
read by the ``security`` collector's breach-sweep read. A federated domain with no recent change raises nothing here.

Not assessed is never clear. :func:`gaps` names each rule that cannot be judged (no audit section, no window record, a
window the read never completed, no or only failed audit streams for the rule); :func:`partials` names each rule that was
judged on less than was asked (an audit span shorter than the window, a read cut at its row cap, some activities
failed). Both map rule id to a reason and leave out a rule that was fully assessed.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from . import register
from ._build import finding, parse_time, records, within_window

SECTION = "breach_audit_events"
FEDERATION_CHANGED = "breach.domain_federation_changed"
ADDED_RECENT = "breach.domain_added_recent"

# Exact activityDisplayName strings; the catalogue (configs/breach-signals.json) is the list the collector reads.
ACTIVITIES: dict[str, frozenset[str]] = {
    FEDERATION_CHANGED: frozenset({"Set federation settings on domain", "Set domain authentication"}),
    ADDED_RECENT: frozenset({"Add unverified domain", "Add verified domain", "Verify domain"}),
}
_RULES = {
    FEDERATION_CHANGED: ("federation", "high", "Domain federation or authentication settings were changed"),
    ADDED_RECENT: ("added", "medium", "A domain was added or verified"),
}
# A window read a little under its requested length (second truncation, clock skew) is not a short span.
_SPAN_TOLERANCE_SECONDS = 3600
# Entra Free keeps directory audits 7 days; a record that does not say is judged on that, never on 30.
_DEFAULT_RETENTION = 7


def _window_record(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((row for row in rows if row.get("kind") == "breach_audit_window"), None)


def _read_activities(window: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [
        item
        for item in window.get("activities") or []
        if isinstance(item, dict) and item.get("activity") in ACTIVITIES[rule_id]
    ]


def _stream_names(window: dict[str, Any], rule_id: str) -> set[str]:
    return {str(item.get("activity")) for item in _read_activities(window, rule_id)}


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to the reason it was not assessed; a rule that is absent from the result was assessed.

    A rule needs at least one of its pinned activity streams in the record, and not every one of those failed: a
    window with no streams for the rule (an empty or misspelled list) is not a clean read.
    """
    rows = records(snapshot, SECTION)
    window = _window_record(rows) if rows is not None else None
    if window is None:
        return {rule_id: "section_absent" for rule_id in ACTIVITIES}
    if window.get("state") == "not_assessed":
        return {rule_id: str(window.get("reason") or "not_assessed") for rule_id in ACTIVITIES}
    found: dict[str, str] = {}
    for rule_id in ACTIVITIES:
        read = _read_activities(window, rule_id)
        if not read:
            found[rule_id] = "activity_streams_absent"
        elif all(item.get("status") == "failed" for item in read):
            found[rule_id] = "activity_read_failed"
    return found


def partials(snapshot: dict[str, Any], *, window_days: int) -> dict[str, str]:
    """Rule id to why it was judged on less than the window asked for (assessed rules only, one reason each).

    Less than asked is: a pinned stream of the rule missing or failed, a window longer than the directory-audit
    retention (the record's ``retention_days``; absent reads as the Free 7), a covered span shorter than the window,
    or a read cut at its row cap.
    """
    rows = records(snapshot, SECTION)
    window = _window_record(rows) if rows is not None else None
    if window is None:
        return {}
    skipped = gaps(snapshot)
    start, end = parse_time(window.get("window_start")), parse_time(window.get("window_end"))
    covered = parse_time(window.get("covered_start")) or start
    span = None if covered is None or end is None else max((end - covered).total_seconds(), 0.0)
    retention = window.get("retention_days")
    retention = retention if isinstance(retention, int) and not isinstance(retention, bool) and retention > 0 else _DEFAULT_RETENTION
    found: dict[str, str] = {}
    for rule_id in ACTIVITIES:
        if rule_id in skipped:
            continue
        read = _read_activities(window, rule_id)
        if _stream_names(window, rule_id) != ACTIVITIES[rule_id]:
            found[rule_id] = "activity_stream_missing"
        elif any(item.get("status") == "failed" for item in read):
            found[rule_id] = "activity_read_failed"
        elif retention < window_days:
            found[rule_id] = f"retention_limited:{retention}"
        elif span is None or span + _SPAN_TOLERANCE_SECONDS < window_days * 86400:
            found[rule_id] = f"audit_span_short:{0 if span is None else max(int(span // 86400), 0)}"
        elif any(item.get("collection_truncated") for item in read):
            found[rule_id] = "collection_truncated"
    return found


@register
def domain_events(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    skipped = gaps(snapshot)
    for event in records(snapshot, SECTION) or []:
        if event.get("kind") != "breach_audit_event" or not event.get("id"):
            continue
        # An event that did not succeed changed nothing.
        if str(event.get("result") or "success").lower() != "success":
            continue
        if not within_window(event.get("activity_time"), now=now, window_days=window_days):
            continue
        for rule_id, (short, severity, title) in _RULES.items():
            if rule_id in skipped or event.get("activity_display_name") not in ACTIVITIES[rule_id]:
                continue
            out.append(
                finding(
                    finding_id=f"breach:domain:{event['id']}:{short}",
                    rule_id=rule_id,
                    severity=severity,
                    title=title,
                    collector="security",
                    section=SECTION,
                    record=event,
                    affected=[str(target) for target in event.get("target_ids") or []] or [str(event["id"])],
                    returned_value=event.get("activity_display_name"),
                )
            )
    return out
