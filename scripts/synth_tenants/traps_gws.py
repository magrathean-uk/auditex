"""Traps: benign look-alikes of each Google Workspace breach signal. A clean twin carrying one must raise no breach rule.

Each trap writes its own label (``traps`` list) naming the signal it imitates and the rule ids that must stay silent.
The mapped hygiene rules (``MAPPED_RULE_IDS``) may legitimately fire on the Google-owned client trap, because its scopes
are broad; labels name the new breach rules there. The internal-forwarding trap names the mapped Gmail rules, which an
internal-only forward must not trip.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .gws import (
    SCOPE_ROOT,
    Tenant,
    add_grant,
    add_mailbox,
    admin_privilege_event,
    authorize_event,
    remove_event,
)
from .plants_gws import (
    HIGH_RISK_SCOPES,
    MAPPED_RULE_IDS,
    NARROW_SCOPES,
    add_token_authorisations,
    add_trash_filter,
    dwd_client_id,
)

# Public id of a Google-owned client (Google Chrome's sign-in client). It is Google's, not a customer's; B5 and the
# catalogue decide the exemption list, and this trap fails the proof if the chosen list misses it.
GOOGLE_OWNED_CLIENT_ID = "77185425430.apps.googleusercontent.com"


def _trap(
    t: Tenant, name: str, signal: str, rule_ids: list[str], object_ids: list[str], *, status: str | None = None,
) -> None:
    label = {"trap": name, "signal": signal, "rule_ids": rule_ids, "object_ids": sorted(object_ids)}
    if status is not None:
        label["status"] = status
    t.labels.traps.append(label)


def trap_google_owned_client(t: Tenant) -> None:
    """A Google-owned OAuth client holding broad Drive and Gmail scopes: Google's own app, not an unverified one."""
    user = t.rng.choice(t.regular_users())["primaryEmail"]
    scopes = [f"{SCOPE_ROOT}drive", f"{SCOPE_ROOT}gmail.readonly", "openid", "email"]
    add_grant(t, user, scopes, display="Google Chrome", client_id=GOOGLE_OWNED_CLIENT_ID)
    _trap(t, "google_owned_client", "gws.oauth_scope", ["google.breach_unverified_app_broad_scope"], [GOOGLE_OWNED_CLIENT_ID, user])


def trap_old_super_admin(t: Tenant) -> None:
    """A super admin created long ago, whose admin grant is in the retained events but outside the window."""
    admin = t.super_admins()[0]
    event = admin_privilege_event(t, admin["primaryEmail"], t.old(60, 170))
    _trap(t, "old_super_admin", "gws.super_admin", ["google.breach_super_admin_recent"],
          [admin["id"], admin["primaryEmail"], event["id"]["uniqueQualifier"]])


def trap_unreadable_admin_creation_time(t: Tenant) -> None:
    """A super admin whose directory ``creationTime`` cannot be read and who has no grant event: whether the account is
    new cannot be told, so the signal must read not assessed (``creation_time_unreadable``), never clear."""
    admin = t.super_admins()[0]
    admin["creationTime"] = "not-a-time"
    _trap(t, "unreadable_admin_creation_time", "gws.super_admin", ["google.breach_super_admin_recent"],
          [admin["id"], admin["primaryEmail"]], status="not_assessed")


def trap_internal_forward(t: Tenant) -> None:
    """Forwarding and a filter that stay inside the primary domain: an assistant's mailbox, not an exfiltration path."""
    user = t.rng.choice(t.regular_users())["primaryEmail"]
    target = f"{t.tok.slot(f'assistant-{t.tok.tag()}', 'identifier', 'mailboxSettings.forwarding')}@{t.domain}"
    for box in [b for b in t.mailboxes if b["userEmail"] == user]:
        t.mailboxes.remove(box)
    filter_id = t.tok.slot(f"filter-{t.tok.tag()}", "system", "mailboxSettings.filters.id")
    box = add_mailbox(t, user, forward_filter={"id": filter_id, "criteria": {"from": t.rng.choice(t.emails)}, "action": {"forward": target}})
    box["autoForwarding"] = {"enabled": True, "emailAddress": target}
    box["forwardingAddresses"] = [{"forwardingEmail": target, "verificationStatus": "accepted"}]
    _trap(t, "internal_forward", "gws.gmail_forwarding_filter", list(MAPPED_RULE_IDS), [user, filter_id, target])


def trap_dwd_cancelled(t: Tenant) -> None:
    """A delegation authorised and then removed inside the window: a later remove event cancels the grant."""
    client = dwd_client_id(t)
    first = authorize_event(t, client, t.rng.sample(HIGH_RISK_SCOPES, 2), t.recent(15, 26))
    second = remove_event(t, client, t.recent(2, 12))
    _trap(t, "dwd_cancelled", "gws.dwd_client", ["google.breach_dwd_client_authorized"],
          [client, first["id"]["uniqueQualifier"], second["id"]["uniqueQualifier"]])


def trap_dwd_old_grant(t: Tenant) -> None:
    """A delegation authorised well before the window and never removed: long-standing, not a new breach signal."""
    client = dwd_client_id(t)
    event = authorize_event(t, client, list(NARROW_SCOPES[:2]), t.old(60, 170))
    _trap(t, "dwd_old_grant", "gws.dwd_client", ["google.breach_dwd_client_authorized"], [client, event["id"]["uniqueQualifier"]])


def trap_token_below_threshold(t: Tenant) -> None:
    client = f"{dwd_client_id(t)}.apps.googleusercontent.com"
    add_token_authorisations(t, client, 4)
    # More events than the threshold, fewer distinct users.
    t.token_authorisations.extend(t.token_authorisations[:2])
    _trap(t, "token_below_threshold", "gws.token_authorize_spread", ["google.breach_token_authorize_spread"], [client])


def trap_token_allow_list(t: Tenant) -> None:
    add_token_authorisations(t, GOOGLE_OWNED_CLIENT_ID, 6)
    _trap(t, "token_allow_list", "gws.token_authorize_spread", ["google.breach_token_authorize_spread"], [GOOGLE_OWNED_CLIENT_ID])


def trap_filter_forwards_security_sender(t: Tenant) -> None:
    filter_id = t.tok.slot(f"filter-{t.tok.tag()}", "system", "mailboxSettings.filters.id")
    t.mailboxes[0]["filters"].append({
        "id": filter_id, "criteria": {"query": "from:no-reply@accounts.google.com"},
        "action": {"forward": f"it@{t.domain}"},
    })
    ordinary_filter = add_trash_filter(t, {"from": f"news@{t.domain} OR billing@{t.domain}"})
    _trap(t, "filter_forwards_security_sender", "gws.filter_trashes_security_sender",
          ["google.breach_filter_trashes_security_sender"], [filter_id, ordinary_filter], status="clear")


TRAPS: dict[str, Callable[[Tenant], Any]] = {
    "google_owned_client": trap_google_owned_client,
    "old_super_admin": trap_old_super_admin,
    "unreadable_admin_creation_time": trap_unreadable_admin_creation_time,
    "internal_forward": trap_internal_forward,
    "dwd_cancelled": trap_dwd_cancelled,
    "dwd_old_grant": trap_dwd_old_grant,
    "token_below_threshold": trap_token_below_threshold,
    "token_allow_list": trap_token_allow_list,
    "filter_forwards_security_sender": trap_filter_forwards_security_sender,
}
