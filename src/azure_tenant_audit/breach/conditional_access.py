"""Breach sweep, Conditional Access: an enforced policy edited within the window that excludes a non-emergency principal.

``modifiedDateTime`` moves on any edit, so an old exclusion on a recently edited policy matches; that is why the finding
is medium. Wave 2 raises it to high when the audit diff shows the exclusion itself was added. Emergency-access
(break-glass) accounts are excluded by design and never count.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from ..conditional_access_audit import added_exclusion_ids, is_ca_update
from . import register
from ._build import (
    audit_span_contains,
    audit_window_record,
    covered_audit_interval,
    finding,
    parse_time,
    records,
    within_window,
)

SECTION = "conditional_access_graph"
AUDIT_SECTION = "breach_audit_events"
RULE_ID = "breach.ca_exclusion_recent"


def _policies(snapshot: dict[str, Any]) -> list[dict[str, Any]] | None:
    rows = records(snapshot, SECTION)
    if rows is None:
        return None
    return [row for row in rows if row.get("kind") == "conditional_access_policy"]


def _enforced(policy: dict[str, Any]) -> bool:
    """An enabled policy (report-only is not enforced) with any grant control: a built-in control, an authentication
    strength, a custom authentication factor or terms of use."""
    grant = policy.get("grant_controls") if isinstance(policy.get("grant_controls"), dict) else {}
    return policy.get("state") == "enabled" and any(
        grant.get(key) for key in ("built_in_controls", "authentication_strength", "custom_auth_factors", "terms_of_use")
    )


def _relevant(policy: dict[str, Any]) -> bool:
    return _enforced(policy) and bool(policy.get("non_break_glass_exclusions"))


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to the reason it was not assessed; absent means assessed.

    Recency is judged per policy: any enforced policy that excludes a non-emergency principal and has no readable
    ``modifiedDateTime`` is a gap, whatever the other policies carry.
    """
    policies = _policies(snapshot)
    if policies is None:
        return {RULE_ID: "section_absent"}
    if any(_relevant(policy) and parse_time(policy.get("modified_date_time")) is None for policy in policies):
        return {RULE_ID: "modified_time_unavailable"}
    return {}


def _covers_rule_window(window: dict[str, Any], start: datetime, end: datetime) -> tuple[datetime, datetime] | None:
    if window.get("state") != "read" or window.get("collection_truncated"):
        return None
    streams = [stream for stream in window.get("activities") or [] if isinstance(stream, dict) and is_ca_update(stream.get("activity"))]
    if len(streams) != 1 or streams[0].get("status") != "ok" or streams[0].get("collection_truncated"):
        return None
    if window.get("malformed_rows") and any(
        not name or is_ca_update(name) for name in window.get("malformed_activities") or [""]
    ):
        return None
    interval = covered_audit_interval(window)
    if interval is None or not audit_span_contains(*interval, rule_start=start, rule_end=end):
        return None
    return max(start, interval[0]), min(end, interval[1])


def _audit_additions(
    snapshot: dict[str, Any], now: datetime, window_days: int,
) -> dict[str, list[tuple[set[str], dict[str, Any]]]]:
    rows = records(snapshot, AUDIT_SECTION) or []
    window = audit_window_record(rows)
    interval = _covers_rule_window(window, now - timedelta(days=window_days), now) if window is not None else None
    if interval is None:
        return {}
    start, end = interval
    additions = defaultdict(list)
    for event in rows:
        if (event.get("kind") != "breach_audit_event" or not event.get("id")
                or not is_ca_update(event.get("activity_display_name"))
                or str(event.get("result") or "").lower() != "success"):
            continue
        moment = parse_time(event.get("activity_time"))
        if moment is None or not start <= moment <= end:
            continue
        for diff in event.get("ca_exclusion_diffs") or []:
            if isinstance(diff, dict) and isinstance(policy_id := diff.get("policy_id"), str):
                if added := added_exclusion_ids(diff):
                    additions[policy_id.lower()].append((added, event))
    return additions


@register
def ca_exclusion_recent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    additions = _audit_additions(snapshot, now, window_days)
    for policy in _policies(snapshot) or []:
        if not _relevant(policy):
            continue
        if not within_window(policy.get("modified_date_time"), now=now, window_days=window_days):
            continue
        excluded = policy.get("non_break_glass_exclusions") or []
        name = policy.get("display_name") or str(policy.get("id"))
        current = {str(value).lower() for value in excluded}
        audit = next((event for added, event in additions.get(str(policy.get("id")).lower(), []) if current & added), None)
        title = ("Conditional Access policy audit shows a non-emergency exclusion was added" if audit else
                 "Conditional Access policy edited recently excludes a non-emergency principal")
        out.append(
            finding(
                finding_id=f"breach:ca_exclusion_recent:{policy.get('id')}",
                rule_id=RULE_ID,
                severity="high" if audit else "medium",
                title=title,
                collector="conditional_access",
                section=SECTION,
                record=policy,
                affected=[name],
                returned_value={"modified": policy.get("modified_date_time"), "excluded": excluded},
                supporting_evidence=(AUDIT_SECTION, audit, "security") if audit else None,
            )
        )
    return out
