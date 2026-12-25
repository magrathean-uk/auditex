"""Breach sweep, mail: inbox rules that forward and hide, or hide behind a name that cannot be read.

Rule metadata only (``inbox_rule_objects``); message bodies are never read and keywords stay minimised. A rule whose
hide state could not be resolved (``hide_from_user_state: unknown``) is never called clear: :func:`gaps` names it so the
report reads the rule as not assessed. Rules hidden through MAPI are invisible to Graph and out of reach here.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from ..data_minimisation import SECURITY_SENDER_SUPPRESSED
from . import register, register_coverage
from ._build import finding, records

SECTION = "inbox_rule_objects"
FORWARD_AND_HIDE = "breach.inbox_rule_forward_and_hide"
OBSCURE_NAME = "breach.inbox_rule_obscure_name"
DELETES_SECURITY_SENDER = "breach.inbox_rule_deletes_security_sender"

# The Hangul fillers are default-ignorable.
# https://www.unicode.org/Public/UCD/latest/ucd/DerivedCoreProperties.txt
# Egyptian Hieroglyph Full Blank and Half Blank also render blank.
_BLANK_ALPHANUMERICS = frozenset("\u115f\u1160\u3164\uffa0\U00013441\U00013442")


def _hides(rule: dict[str, Any]) -> bool | None:
    """True when the rule deletes or hides mail, ``None`` when that cannot be told, False otherwise."""
    if rule.get("delete_action") or rule.get("hide_from_user"):
        return True
    return None if rule.get("hide_from_user_state") == "unknown" else False


def _obscure(name: Any) -> bool:
    return not any(char.isalnum() and char not in _BLANK_ALPHANUMERICS for char in str(name or ""))


def _enabled(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [row for row in rows if row.get("is_enabled") and row.get("user_id") and row.get("rule_id")]


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to the reason it was not assessed (``section_absent``, ``hide_state_unknown``, ``inbox_rule_state_not_read``
    or ``inbox_rule_recipient_not_read``); absent means assessed."""
    rows = records(snapshot, SECTION)
    if rows is None:
        return {FORWARD_AND_HIDE: "section_absent", OBSCURE_NAME: "section_absent"}
    found: dict[str, str] = {}
    for rule in rows:
        # A rule that came back without a readable switch may be on.
        switch_unread, hides = type(rule.get("is_enabled")) is not bool, _hides(rule)
        if rule.get("is_enabled") is False or hides is False:
            continue
        recipient_unread = not rule.get("forwards_externally") and rule.get("forwards_externally_state") == "unknown"
        if hides and not switch_unread:
            if recipient_unread:
                found.setdefault(FORWARD_AND_HIDE, "inbox_rule_recipient_not_read")
            continue
        reason = "inbox_rule_state_not_read" if switch_unread else "hide_state_unknown"
        if rule.get("forwards_externally") or recipient_unread:
            found[FORWARD_AND_HIDE] = reason
        if _obscure(rule.get("display_name")):
            found[OBSCURE_NAME] = reason
    return found


@register_coverage
def coverage(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> tuple[dict[str, str], dict[str, str]]:
    # An empty section is left out of the snapshot, so the collector ledger decides whether it was read.
    return {rule_id: reason for rule_id, reason in gaps(snapshot).items() if reason != "section_absent"}, {}


@register
def inbox_rules(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rule in _enabled(records(snapshot, SECTION) or []):
        hides = _hides(rule)
        affected = [rule.get("user_principal_name") or rule.get("user_mail") or str(rule["user_id"])]
        base = {"collector": "mailbox_forwarding", "section": SECTION, "record": rule, "affected": affected}
        key = f"{rule['user_id']}:{rule['rule_id']}"
        if rule.get("forwards_externally") and hides:
            out.append(
                finding(
                    finding_id=f"breach:{key}:forward_and_hide",
                    rule_id=FORWARD_AND_HIDE,
                    severity="high",
                    title="Inbox rule forwards mail externally and hides it from the user",
                    returned_value=rule.get("external_recipients"),
                    **base,
                )
            )
        if hides and _obscure(rule.get("display_name")):
            out.append(
                finding(
                    finding_id=f"breach:{key}:obscure_name",
                    rule_id=OBSCURE_NAME,
                    severity="medium",
                    title="Inbox rule hides mail and has an empty or unreadable name",
                    returned_value=rule.get("display_name"),
                    **base,
                )
            )
    return out


@register
def security_sender_rules(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    return [
        finding(
            finding_id=f"breach:{rule['user_id']}:{rule['rule_id']}:deletes_security_sender",
            rule_id=DELETES_SECURITY_SENDER,
            severity="high",
            title="Inbox rule suppresses mail from a security sender",
            collector="mailbox_forwarding",
            section=SECTION,
            record=rule,
            affected=[rule.get("user_principal_name") or rule.get("user_mail") or rule["user_id"]],
            returned_value=True,
        )
        for rule in records(snapshot, SECTION) or []
        if rule.get("is_enabled") is True and rule.get(SECURITY_SENDER_SUPPRESSED) is True
        and all(isinstance(rule.get(key), str) and rule[key] for key in ("rule_id", "user_id"))
    ]


@register_coverage
def security_sender_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    if any(
        row.get("source") == "mailbox_forwarding.messageRules"
        and (row.get("complete") is not True or row.get("collection_status") != "collected")
        for row in records(snapshot, "normalization_coverage") or []
    ):
        return {DELETES_SECURITY_SENDER: "inbox_rule_security_sender_unreadable"}, {}
    section = snapshot.get(SECTION)
    if SECTION not in snapshot:
        return {}, {}  # The report's collector ledger distinguishes a complete empty list from an absent collector.
    rows = section.get("records") if isinstance(section, dict) else None
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or type(row.get("is_enabled")) is not bool
        or (row["is_enabled"] and (
            type(row.get(SECURITY_SENDER_SUPPRESSED)) is not bool
            or not all(isinstance(row.get(key), str) and row[key] for key in ("rule_id", "user_id"))
        ))
        for row in rows
    ):
        return {DELETES_SECURITY_SENDER: "inbox_rule_security_sender_unreadable"}, {}
    return {}, {}
