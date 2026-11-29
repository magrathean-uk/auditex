"""Breach sweep, Conditional Access: an enforced policy edited within the window that excludes a non-emergency principal.

``modifiedDateTime`` moves on any edit, so an old exclusion on a recently edited policy matches; that is why the finding
is medium. Wave 2 raises it to high when the audit diff shows the exclusion itself was added. Emergency-access
(break-glass) accounts are excluded by design and never count.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from . import register
from ._build import finding, parse_time, records, within_window

SECTION = "conditional_access_graph"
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


@register
def ca_exclusion_recent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for policy in _policies(snapshot) or []:
        if not _relevant(policy):
            continue
        if not within_window(policy.get("modified_date_time"), now=now, window_days=window_days):
            continue
        excluded = policy.get("non_break_glass_exclusions") or []
        name = policy.get("display_name") or str(policy.get("id"))
        out.append(
            finding(
                finding_id=f"breach:ca_exclusion_recent:{policy.get('id')}",
                rule_id=RULE_ID,
                severity="medium",
                title="Conditional Access policy edited recently excludes a non-emergency principal",
                collector="conditional_access",
                section=SECTION,
                record=policy,
                affected=[name],
                returned_value={"modified": policy.get("modified_date_time"), "excluded": excluded},
            )
        )
    return out
