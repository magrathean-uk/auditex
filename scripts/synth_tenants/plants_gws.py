"""Plants for the Google Workspace breach signals: one function each, recording what must be found in ``t.labels``.

Recent evidence sits inside the 30-day window relative to ``as_of``; everything else sits outside it. Each plant names
the rule ids that must fire. The Gmail forwarding signal has no new rule (plan section 2): its plants name the existing
hygiene rules the catalogue maps to it.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .core import iso
from .gws import (
    SCOPE_ROOT,
    SHORT_SPAN_DAYS,
    Tenant,
    add_grant,
    add_mailbox,
    add_user,
    admin_privilege_event,
    authorize_event,
)

# The new wave 1 rule ids of the GWS breach signals, and the existing rules mapped to the forwarding signal.
BREACH_RULE_IDS = (
    "google.breach_dwd_client_authorized",
    "google.breach_unverified_app_broad_scope",
    "google.breach_super_admin_recent",
    "google.breach_token_authorize_spread",
    "google.breach_filter_trashes_security_sender",
)
MAPPED_RULE_IDS = (
    "google.gmail_filter_external_forwarding",
    "google.gmail_hidden_forwarding_filter",
    "google.gmail_external_forwarding",
)

# Scopes the plan's severity split names: mail, Gmail settings, full Drive, admin directory write, cloud-platform.
HIGH_RISK_SCOPES = (
    "https://mail.google.com/", f"{SCOPE_ROOT}gmail.modify", f"{SCOPE_ROOT}gmail.settings.basic", f"{SCOPE_ROOT}drive",
    f"{SCOPE_ROOT}admin.directory.user", f"{SCOPE_ROOT}cloud-platform",
)
NARROW_SCOPES = (f"{SCOPE_ROOT}calendar.readonly", f"{SCOPE_ROOT}contacts.readonly", f"{SCOPE_ROOT}userinfo.email")
SCRIPT_SCOPES = (f"{SCOPE_ROOT}script.external_request", f"{SCOPE_ROOT}script.scriptapp")

REQUIRED_SECTION = {
    "gws.dwd_client": ("google_breach_events", "breachEvents"),
    "gws.super_admin": ("google_breach_events", "breachEvents"),
    "gws.oauth_scope": ("google_directory", "oauthGrants"),
    "gws.gmail_forwarding_filter": ("google_gmail_settings", "mailboxSettings"),
    "gws.token_authorize_spread": ("google_token_authorize_events", "tokenAuthorizeEvents"),
    "gws.filter_trashes_security_sender": ("google_gmail_settings", "mailboxSettings"),
}


def _plant(t: Tenant, signal: str, kind: str, rule_ids: list[str], object_ids: list[str], **extra: Any) -> None:
    t.labels.plants.append({"signal": signal, "kind": kind, "rule_ids": rule_ids, "object_ids": sorted(object_ids), **extra})


def dwd_client_id(t: Tenant) -> str:
    """A service-account client id: the 21-digit numeric id Domain-wide Delegation is granted to."""
    return t.tok.slot(f"1{t.rng.randrange(10**19, 10**20)}", "system", "breachEvents.clientId")


def plant_dwd_client(t: Tenant) -> None:
    broad = t.rng.random() < 0.6
    scopes = t.rng.sample(HIGH_RISK_SCOPES, t.rng.randint(1, 3)) if broad else list(NARROW_SCOPES[: t.rng.randint(1, 2)])
    client = dwd_client_id(t)
    event = authorize_event(t, client, scopes, t.recent(2, 26))
    _plant(t, "gws.dwd_client", "broad_scopes" if broad else "narrow_scopes", ["google.breach_dwd_client_authorized"],
           [client, event["id"]["uniqueQualifier"]], severity="high" if broad else "medium")


def plant_oauth_scope(t: Tenant) -> None:
    # The product rule fires on an unregistered (``anonymous``) client only; tokens.list carries no reliable Apps Script
    # marker, so an Apps Script project is not planted as its own kind (open point in the integration result).
    kind = t.rng.choice(("anonymous", "anonymous_script_scopes"))
    user = t.rng.choice(t.regular_users())["primaryEmail"]
    broad = t.rng.sample(HIGH_RISK_SCOPES, t.rng.randint(1, 3))
    grant = add_grant(t, user, [*broad, *(SCRIPT_SCOPES if kind == "anonymous_script_scopes" else ())], anonymous=True)
    _plant(t, "gws.oauth_scope", kind, ["google.breach_unverified_app_broad_scope"], [grant["clientId"], user])


def plant_gmail_forwarding_filter(t: Tenant) -> None:
    kind = t.rng.choice(("hidden_filter", "forward_filter", "auto_forward"))
    user = t.rng.choice(t.regular_users())["primaryEmail"]
    target = f"{t.tok.slot(f'relay-{t.tok.tag()}', 'identifier', 'mailboxSettings.forwarding')}@{t.other}"
    for box in [b for b in t.mailboxes if b["userEmail"] == user]:
        t.mailboxes.remove(box)  # one row per mailbox: the planted row replaces the clean one
    if kind != "auto_forward":
        hidden = kind == "hidden_filter"
        filter_id = t.tok.slot(f"filter-{t.tok.tag()}", "system", "mailboxSettings.filters.id")
        action: dict[str, Any] = {"forward": target, **({"removeLabelIds": ["INBOX"]} if hidden else {})}
        add_mailbox(t, user, forward_filter={"id": filter_id, "criteria": {"from": t.rng.choice(t.emails)}, "action": action})
        rules = ["google.gmail_hidden_forwarding_filter" if hidden else "google.gmail_filter_external_forwarding"]
        objects = [user, filter_id, target]
    else:
        box = add_mailbox(t, user)
        box["autoForwarding"] = {"enabled": True, "emailAddress": target}
        box["forwardingAddresses"] = [{"forwardingEmail": target, "verificationStatus": "accepted"}]
        rules = ["google.gmail_external_forwarding"]
        objects = [user, target]
    _plant(t, "gws.gmail_forwarding_filter", kind, rules, objects, mapped=True)


def plant_super_admin(t: Tenant) -> None:
    kind = t.rng.choice(("new_account", "grant_event"))
    if kind == "new_account":
        user = add_user(t, admin=True, created=t.recent(2, 26))
        _plant(t, "gws.super_admin", kind, ["google.breach_super_admin_recent"], [user["id"], user["primaryEmail"]])
        return
    user = t.rng.choice(t.regular_users())
    user["isAdmin"] = True
    t.assignments.append({"roleId": "role-super", "assignedTo": user["id"]})
    event = admin_privilege_event(t, user["primaryEmail"], t.recent(2, 26))
    _plant(t, "gws.super_admin", kind, ["google.breach_super_admin_recent"],
           [user["id"], user["primaryEmail"], event["id"]["uniqueQualifier"]])


def add_token_authorisations(t: Tenant, client: str, count: int) -> None:
    for index in range(count):
        t.token_authorisations.append({
            "id": {"time": iso(t.recent())},
            "actor": {"profileId": str(100_000 + index)},
            "events": [{"name": "authorize", "parameters": [
                {"name": "client_id", "value": client},
                {"name": "app_name", "value": "Synthetic OAuth client"},
                {"name": "scope", "value": f"{SCOPE_ROOT}gmail.modify"},
            ]}],
        })


def plant_token_authorize_spread(t: Tenant) -> None:
    client = f"{dwd_client_id(t)}.apps.googleusercontent.com"
    add_token_authorisations(t, client, 5)
    _plant(t, "gws.token_authorize_spread", "five_distinct_users", ["google.breach_token_authorize_spread"], [client])


def add_trash_filter(t: Tenant, criteria: dict[str, str]) -> str:
    filter_id = t.tok.slot(f"filter-{t.tok.tag()}", "system", "mailboxSettings.filters.id")
    t.mailboxes[0]["filters"].append({
        "id": filter_id, "criteria": criteria,
        "action": {"addLabelIds": ["TRASH"]},
    })
    return filter_id


def plant_security_sender_filter(t: Tenant) -> None:
    sender = f"security@{t.domain}"
    ordinary = f"news@{t.domain}"
    for criteria in (
        {"query": f"from:{sender}"},
        {"from": f"{sender} OR alerts"},
        {"from": f"{ordinary}|{sender}"},
        {"from": f"{{{ordinary} {sender}}}"},
        {"from": f"({ordinary} OR {sender})"},
        {"query": f"from:({sender})"},
        {"query": f"from:{sender} OR alerts"},
        {"query": f"from:{{{ordinary} {sender}}}"},
    ):
        filter_id = add_trash_filter(t, criteria)
        _plant(t, "gws.filter_trashes_security_sender", "trashes_security_mail",
               ["google.breach_filter_trashes_security_sender"], [filter_id])


PLANTS: dict[str, Callable[[Tenant], None]] = {
    "gws.dwd_client": plant_dwd_client,
    "gws.oauth_scope": plant_oauth_scope,
    "gws.gmail_forwarding_filter": plant_gmail_forwarding_filter,
    "gws.super_admin": plant_super_admin,
    "gws.token_authorize_spread": plant_token_authorize_spread,
    "gws.filter_trashes_security_sender": plant_security_sender_filter,
}


def apply_gap(t: Tenant, signal: str) -> None:
    """Remove, block or shorten the evidence a signal needs. The signal must then read not assessed or partial, never
    clear; the label names the status and the reason prefix it must carry."""
    collector, section = REQUIRED_SECTION[signal]
    modes = {
        "gws.dwd_client": ["blocked", "absent", "short_span"],
        "gws.super_admin": ["blocked", "absent", "short_span"],
        "gws.oauth_scope": ["blocked", "unreadable_grants"],
        "gws.gmail_forwarding_filter": ["blocked", "absent", "single_mailbox"],
        "gws.token_authorize_spread": ["token_cap"],
        "gws.filter_trashes_security_sender": ["single_mailbox"],
    }[signal]
    mode = t.rng.choice(modes)
    if mode == "blocked":
        t.blocked_sections.append((collector, section))
        # A blocked events read has no readable window; a blocked directory read is a blocked collector.
        status, reason = "not_assessed", "window_unreadable" if collector == "google_breach_events" else f"collector_blocked:{collector}"
    elif mode == "short_span":
        t.breach_span_days = SHORT_SPAN_DAYS
        status, reason = "partial", f"audit_span_short:{SHORT_SPAN_DAYS}"
    elif mode == "unreadable_grants":
        # tokens.list failed for some users: their grants are unknown, so the OAuth signal cannot read clear.
        for user in t.rng.sample(t.regular_users(), 2):
            t.grant_errors.append({"userKey": user["primaryEmail"], "error_class": "insufficient_permissions",
                                   "error": "tokens.list was refused for this user."})
        status, reason = "partial", "oauth_grants_unreadable"
    elif mode == "token_cap":
        add_token_authorisations(t, dwd_client_id(t), 4)
        t.token_authorisations_capped = True
        status, reason = "partial", f"collector_partial:{collector}"
    elif mode == "single_mailbox":
        # Only the signed-in mailbox is read and its delegates are skipped: the Gmail read is partial. The block's
        # ``subject_scoped`` reason comes from the auth mode of a live run, which an offline replay does not carry.
        t.single_mailbox = True
        status, reason = ("not_assessed", "subject_scoped") if signal == "gws.filter_trashes_security_sender" else (
            "partial", f"collector_partial:{collector}",
        )
    else:
        t.dropped_collectors.append(collector)
        status, reason = "not_assessed", "collector_not_run"
    t.labels.gaps.append({"signal": signal, "mode": mode, "status": status, "reason": reason})

