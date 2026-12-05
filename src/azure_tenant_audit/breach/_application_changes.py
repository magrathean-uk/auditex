"""Read the bounded Entra application audit streams used by the two application rules."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from ..application_audit import application_audit_activity
from ._build import audit_span_contains, covered_audit_interval, parse_time

SECTION = "breach_audit_events"


def _stream_complete(window: dict[str, Any], names: tuple[str, ...]) -> bool:
    streams = window.get("activities")
    if not isinstance(streams, list) or not all(isinstance(stream, dict) for stream in streams):
        return False
    selected = [stream for stream in streams if application_audit_activity(stream.get("activity")) in names]
    if Counter(application_audit_activity(stream.get("activity")) for stream in selected) != Counter(names):
        return False

    def incomplete(stream: dict[str, Any]) -> bool:
        return stream.get("status") != "ok" or stream.get("collection_truncated", False) is not False

    if any(incomplete(stream) for stream in selected):
        return False
    cut = window.get("collection_truncated", False)
    if not isinstance(cut, bool) or (cut and not any(stream.get("collection_truncated") for stream in streams)):
        return False
    # A section-wide gap is compatible with a complete selected read only when a different stream accounts for it.
    return (window["state"] == "read" and not window.get("error_class")) or any(incomplete(stream) for stream in streams)


def _might_have_malformed_rows(window: dict[str, Any], names: tuple[str, ...]) -> bool:
    if not window.get("malformed_rows"):
        return False
    malformed = window.get("malformed_activities")
    return not isinstance(malformed, list) or not malformed or any(
        not name or application_audit_activity(name) in names for name in malformed
    )


def audited_changes(
    snapshot: dict[str, Any],
    *,
    now: datetime | None,
    window_days: int,
    activities: tuple[str, ...],
    field: str,
    project: Callable[[Any], dict[str, Any]],
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], str | None]:
    """Return readable changes and the rule's coverage gap. An unreadable target does not attest to a change."""
    section = snapshot.get(SECTION)
    rows = section.get("records") if isinstance(section, dict) else None
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return [], "collector_partial"
    windows = [row for row in rows if row.get("kind") == "breach_audit_window"]
    if len(windows) != 1 or windows[0].get("state") not in ("read", "partial"):
        return [], "collector_partial"
    window = windows[0]
    try:
        interval = covered_audit_interval(window)
    except OverflowError:
        interval = None
    if interval is None or interval[0] >= interval[1]:
        return [], "collector_partial"
    covered, end = interval
    as_of = now or end
    duration = timedelta(days=window_days)
    start = as_of - duration
    # The shared clock tolerance permits skew, but a read of a shorter interval cannot cover the window.
    if min(end, as_of) - covered < duration or not audit_span_contains(covered, end, rule_start=start, rule_end=as_of):
        days = max((min(end, as_of) - max(start, covered)).days, 0)
        return [], f"audit_span_short:{days}"
    if not _stream_complete(window, activities):
        return [], "collector_partial"

    unreadable = _might_have_malformed_rows(window, activities)
    changes = []
    for row in rows:
        if row.get("kind") != "breach_audit_event" or application_audit_activity(row.get("activity_display_name")) not in activities:
            continue
        time = parse_time(row.get("activity_time"))
        if time is None:
            unreadable = True
            continue
        if not start <= time <= as_of:
            continue
        result = row.get("result")
        outcome = result.casefold() if isinstance(result, str) else None
        if outcome == "failure":
            continue
        if outcome != "success" or not covered <= time <= end or not isinstance(row.get("id"), str) or not row["id"]:
            unreadable = True
            continue
        targets = row.get(field)
        if not isinstance(targets, list) or not targets:
            unreadable = True
            continue
        for value in targets:
            try:
                projected = project(value)
            except ValueError:
                unreadable = True
            else:
                changes.append((row, projected))
    return changes, "unparsable" if unreadable else None
