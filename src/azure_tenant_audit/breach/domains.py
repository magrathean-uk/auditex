"""Breach sweep, domains: a federation or authentication change, or a domain added or verified, inside the window.

Answered from ``breach_audit_events`` only (Graph domains carry no creation date): successful directory-audit events
read by the ``security`` collector's breach-sweep read. A federated domain with no recent change raises nothing here.

Not assessed is never clear. :func:`gaps` names each rule that cannot be judged (no audit section, no window record, a
window the read never completed or with unreadable bounds, no or only failed audit streams for the rule);
:func:`partials` names each rule that was judged on less than was asked (a covered interval that does not contain the
rule interval, a read cut at its row cap, some activities failed or partial, malformed rows). Both map rule id to a
reason and leave out a rule that was fully assessed.
"""
from __future__ import annotations

from datetime import datetime, timedelta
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


def _bounds(window: dict[str, Any]) -> tuple[datetime, datetime] | None:
    start, end = parse_time(window.get("window_start")), parse_time(window.get("window_end"))
    return None if start is None or end is None or start >= end else (start, end)


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to the reason it was not assessed; a rule that is absent from the result was assessed.

    A rule needs readable bounds, a readable ``covered_start`` when one is recorded, at least one of its pinned
    activity streams in the record, and not every one of those failed: a window with no streams for the rule (an
    empty or misspelled list) is not a clean read.
    """
    rows = records(snapshot, SECTION)
    window = _window_record(rows) if rows is not None else None
    if window is None:
        return {rule_id: "section_absent" for rule_id in ACTIVITIES}
    if window.get("state") == "not_assessed":
        return {rule_id: str(window.get("reason") or "not_assessed") for rule_id in ACTIVITIES}
    if _bounds(window) is None:
        return {rule_id: "invalid_window" for rule_id in ACTIVITIES}
    if window.get("covered_start") is not None and parse_time(window.get("covered_start")) is None:
        # A covered start the collector would never write: what the read covered cannot be told.
        return {rule_id: "invalid_covered_start" for rule_id in ACTIVITIES}
    found: dict[str, str] = {}
    for rule_id in ACTIVITIES:
        read = _read_activities(window, rule_id)
        if not read:
            found[rule_id] = "activity_streams_absent"
        elif all(item.get("status") == "failed" for item in read):
            found[rule_id] = "activity_read_failed"
    return found


def _retention(window: dict[str, Any]) -> int:
    value = window.get("retention_days")
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else _DEFAULT_RETENTION


def _short_span(window: dict[str, Any], *, window_days: int, now: datetime | None) -> int | None:
    """Whole days of the rule interval the read covered when it covered less than all of it; None when it covered all.

    The rule interval is ``[now - window_days, now]`` (``now`` is the run's as-of instant; without one, the read's
    own end). The covered interval is ``[covered, window_end]`` where ``covered`` is the latest of the recorded
    ``covered_start``, ``window_start`` and ``window_end`` minus the retention: a record that claims more than the log
    keeps, or that names no covered start, is judged on what the log could hold, whatever wrote the record.
    """
    bounds = _bounds(window)
    if bounds is None:
        return 0
    start, end = bounds
    covered = max(parse_time(window.get("covered_start")) or start, start, end - timedelta(days=_retention(window)))
    eval_end = now or end
    rule_start = eval_end - timedelta(days=window_days)
    tolerance = timedelta(seconds=_SPAN_TOLERANCE_SECONDS)
    if covered <= rule_start + tolerance and end + tolerance >= eval_end:
        return None
    overlap = min(end, eval_end) - max(covered, rule_start)
    return max(int(overlap.total_seconds() // 86400), 0)


def _malformed_for(window: dict[str, Any], rule_id: str) -> int:
    """Malformed rows that could belong to the rule: one naming its activity, or naming none (count is the total)."""
    count = window.get("malformed_rows")
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return 0
    names = {str(name) for name in window.get("malformed_activities") or [""]}
    return count if "" in names or names & ACTIVITIES[rule_id] else 0


def partials(snapshot: dict[str, Any], *, window_days: int, now: datetime | None = None) -> dict[str, str]:
    """Rule id to why it was judged on less than the window asked for (assessed rules only, one reason each).

    Less than asked is: a pinned stream of the rule missing, failed or not fully read; a malformed row the rule may
    have needed; a window longer than the directory-audit retention (the record's ``retention_days``; absent reads
    as the Free 7); a covered interval that does not contain the rule interval (short, or ending before ``now``);
    a read cut at its row cap (a stream of the rule, or the section as a whole); or a window record in any state but
    ``read`` that names an error for no reason above.
    """
    rows = records(snapshot, SECTION)
    window = _window_record(rows) if rows is not None else None
    if window is None:
        return {}
    skipped = gaps(snapshot)
    retention = _retention(window)
    short = _short_span(window, window_days=window_days, now=now)
    found: dict[str, str] = {}
    for rule_id in ACTIVITIES:
        if rule_id in skipped:
            continue
        read = _read_activities(window, rule_id)
        malformed = _malformed_for(window, rule_id)
        if _stream_names(window, rule_id) != ACTIVITIES[rule_id]:
            found[rule_id] = "activity_stream_missing"
        elif any(item.get("status") == "failed" for item in read):
            found[rule_id] = "activity_read_failed"
        elif any(item.get("status") != "ok" and not item.get("collection_truncated") for item in read):
            # A stream cut at its cap reads ``collection_truncated`` below; any other non-ok stream is partial.
            found[rule_id] = "activity_read_partial"
        elif malformed:
            found[rule_id] = f"malformed_rows:{malformed}"
        elif retention < window_days:
            found[rule_id] = f"retention_limited:{retention}"
        elif short is not None:
            found[rule_id] = f"audit_span_short:{short}"
        elif window.get("collection_truncated") or any(item.get("collection_truncated") for item in read):
            # The whole read cut at its cap counts even when no stream of this rule says so.
            found[rule_id] = "collection_truncated"
        elif window.get("state") != "read" and (window.get("state") != "partial" or window.get("error_class")):
            found[rule_id] = "audit_read_partial"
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
