"""Traps: benign look-alikes of each breach signal. A clean twin carrying one must raise no new breach rule.

Each trap writes its own label (``traps`` list) naming the signal it imitates and the rule ids that must stay silent.
Mapped hygiene rules (for example ``app_consent.high_privilege``) may still fire on a trap; labels list new breach rules only.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import Any

from . import federation_m365
from .core import iso, new_guid
from .m365 import (
    ACTIVITY_UPDATE_APP,
    ACTIVITY_UPDATE_SP,
    Tenant,
    add_app,
    add_domain,
    audit_event,
    key_credential,
    message_rule,
    password_credential,
)
from .plants_m365 import (
    HIGH_RISK_DELEGATED,
    SYNC_RULE,
    SYNC_SIGNAL,
    _partner,
    add_sync_partner,
    ca_exclusion_change,
    consent_event,
    federated_credential,
    federation_event,
    key_event,
)


def _trap(t: Tenant, name: str, signal: str, rule_ids: list[str], object_ids: list[str], *, expected_severity: str | None = None) -> None:
    label = {"trap": name, "signal": signal, "rule_ids": rule_ids, "object_ids": sorted(object_ids)}
    if expected_severity is not None:
        label["expected_severity"] = expected_severity
    t.labels.traps.append(label)


def trap_rotation(t: Tenant) -> None:
    """A planned secret rotation on an ordinary integration app: new secret inside the window, the old one ending close
    by. An attacker can copy that shape, so it stays a finding, at low severity."""
    start = t.recent(5, 20)
    old = password_credential(t, "primary-2025", t.old(300, 500), start + timedelta(days=t.rng.uniform(-25, 25)))
    new = password_credential(t, "primary-2026", start, t.later(300, 700))
    ref = add_app(t, "Rotation Sync", app_creds=[old, new])
    _trap(t, "rotation", "m365.app_credential",
          ["breach.app_credential_added"], [ref.object_id, new["key_id"]], expected_severity="low")


def trap_internal_forward(t: Tenant) -> None:
    """A user forwards to a colleague inside the tenant: internal only, ordinarily named, visible."""
    user, colleague = t.rng.sample(t.regular_users(), 2)
    rule = message_rule(t, user, "Cover while on leave", forward_to=[colleague["mail"]])
    _trap(t, "internal_forward", "m365.mail_forwarding_rule",
          ["breach.inbox_rule_forward_and_hide", "breach.inbox_rule_obscure_name"], [rule["rule_id"], user["id"]])


def trap_breakglass_ca_exclusion(t: Tenant) -> None:
    """An in-window policy update adds only the emergency-access accounts."""
    policy = t.rng.choice(t.ca_policies)
    ca_exclusion_change(t, policy, t.recent(), [], list(t.emergency_ids))
    _trap(t, "breakglass_ca_exclusion", "m365.ca_exclusion", ["breach.ca_exclusion_recent"], [policy["id"], *t.emergency_ids])


def trap_old_federated_domain(t: Tenant) -> None:
    """A federated domain with no change in the audit window: context, not a finding."""
    name = f"legacy-{t.slug}.example"
    add_domain(t, name, "Federated")
    _trap(t, "old_federated_domain", "m365.domain_federation",
          ["breach.domain_federation_changed", "breach.domain_added_recent"], [name])


def trap_verified_publisher_app(t: Tenant) -> None:
    """A verified-publisher app with high scopes, and an unverified app that holds only low scopes."""
    verified = add_app(t, "Verified Mail Suite", owner=new_guid(t.rng), verified_publisher={
        "displayName": "Verified Mail Suite Ltd", "verifiedPublisherId": str(t.rng.randrange(10**7, 10**8)), "addedDateTime": iso(t.old(100, 900)),
    })
    low = add_app(t, "Weather Widget", owner=new_guid(t.rng), verified_publisher={})
    for ref, scope in ((verified, ["openid", "profile", "User.Read", *t.rng.sample(HIGH_RISK_DELEGATED, 2)]), (low, ["openid", "profile", "User.Read"])):
        t.grants.append({"id": f"grant-{ref.sp_id[:8]}", "clientId": ref.sp_id, "resourceId": t.graph_sp_id,
                         "consentType": "AllPrincipals", "scope": " ".join(scope)})
    _trap(t, "verified_publisher_app", "m365.consent_grant", ["breach.unverified_app_high_scope_consent"], [verified.sp_id, low.sp_id])


def trap_tidy_rule(t: Tenant) -> None:
    """A user's own tidy-up rule: moves a mailing list to a folder, named plainly, forwards nothing."""
    user = t.rng.choice(t.regular_users())
    rule = message_rule(t, user, "Move mailing list", move_to="Mailing lists", conditions={"senderContains": ["list"]})
    _trap(t, "tidy_rule", "m365.mail_forwarding_rule",
          ["breach.inbox_rule_forward_and_hide", "breach.inbox_rule_obscure_name"], [rule["rule_id"], user["id"]])


def trap_existing_partner(t: Tenant) -> None:
    partner_id = new_guid(t.rng)
    t.partners.append(_partner(partner_id, "Existing Services Partner", service_provider=True))
    audit_event(t, "Add partner to company", t.old(60, 90), {"id": partner_id}, category="DirectoryManagement")
    removed = audit_event(t, "Remove partner from company", t.recent(), {"id": new_guid(t.rng)}, category="DirectoryManagement")
    _trap(t, "existing_partner", "m365.partner_relationship", ["breach.partner_added_recent"],
          [partner_id, removed["id"]])


def trap_old_ca_exclusion(t: Tenant) -> None:
    policy = t.rng.choice(t.ca_policies)
    old = list(policy["conditions"]["users"]["excludeUsers"])
    excluded = [*old, t.rng.choice(t.regular_users())["id"]]
    ca_exclusion_change(t, policy, t.old(45, 60), old, excluded)
    ca_exclusion_change(t, policy, t.recent(), excluded, excluded)
    _trap(t, "old_ca_exclusion", "m365.ca_exclusion", ["breach.ca_exclusion_recent"], [policy["id"]], expected_severity="medium")


def trap_unparsable_ca_exclusion(t: Tenant) -> None:
    policy = t.rng.choice(t.ca_policies)
    old = list(policy["conditions"]["users"]["excludeUsers"])
    excluded = [*old, t.rng.choice(t.regular_users())["id"]]
    ca_exclusion_change(t, policy, t.recent(), old, excluded, unparsable=True)
    _trap(t, "unparsable_ca_exclusion", "m365.ca_exclusion", ["breach.ca_exclusion_recent"], [policy["id"]], expected_severity="medium")


def trap_old_consent(t: Tenant) -> None:
    ref = add_app(t, "Established consent integration")
    # Replay a saved span wider than the 30-day rule window so the rule sees the old event.
    t.audit_window_days = t.audit_retention_days = 31
    consent_event(t, ref, t.old(30.1, 30.9), "Mail.Send")
    _trap(t, "old_consent", "m365.consent_grant", ["breach.consent_granted_recent"], [ref.sp_id])


def trap_app_certificate_update(t: Tenant) -> None:
    """An expired certificate is taken off an application: the key list changes and nothing is added."""
    ref = add_app(t, "Certificate rotation integration")
    key_event(t, ACTIVITY_UPDATE_APP, ref.object_id, [key_credential(t, "CN=old", t.old(400, 600), t.old(40, 60))], [])
    _trap(t, "app_certificate_update", "m365.app_credential",
          ["breach.federated_credential_added", "breach.app_credential_added"], [ref.object_id])


def trap_federated_credential_removed(t: Tenant) -> None:
    ref = add_app(t, "Retired build integration")
    credential = federated_credential(t)
    federation_event(t, ACTIVITY_UPDATE_SP, ref.sp_id, [credential], [])
    _trap(t, "federated_credential_removed", "m365.app_credential", ["breach.federated_credential_added"], [credential["Id"]])


def trap_cross_tenant_sync(t: Tenant) -> None:
    disabled = add_sync_partner(t, "Inbound Synchronisation Disabled", allowed=False)
    absent = add_sync_partner(t, "No Synchronisation Policy", allowed=False)
    t.labels.traps.append({
        "trap": "partner_sync_disabled_or_absent", "signal": SYNC_SIGNAL, "rule_ids": [SYNC_RULE],
        "object_ids": sorted([disabled, absent]), "status": "clear",
    })


def _federation_trap(t: Tenant, name: str, build: Callable[[Tenant], tuple[str, list[str]]]) -> None:
    """Golden SAML near misses (scripts/synth_tenants/federation_m365.py): the federation rule must stay silent."""
    signal, object_ids = build(t)
    _trap(t, name, signal, [federation_m365.RULE_ID], object_ids)


def trap_rule_deletes_newsletters(t: Tenant) -> None:
    user = t.rng.choice(t.regular_users())
    rule = message_rule(t, user, "오래된 뉴스레터", delete=True, conditions={"senderContains": ["news@mailer.example"]})
    _trap(t, "rule_deletes_newsletters", "m365.inbox_rule_deletes_security_sender",
          ["breach.inbox_rule_deletes_security_sender", "breach.inbox_rule_obscure_name"], [rule["rule_id"]])


TRAPS: dict[str, Callable[[Tenant], Any]] = {
    "rotation": trap_rotation,
    "internal_forward": trap_internal_forward,
    "breakglass_ca_exclusion": trap_breakglass_ca_exclusion,
    "old_federated_domain": trap_old_federated_domain,
    "verified_publisher_app": trap_verified_publisher_app,
    "tidy_rule": trap_tidy_rule,
    "existing_partner": trap_existing_partner,
    "old_ca_exclusion": trap_old_ca_exclusion,
    "unparsable_ca_exclusion": trap_unparsable_ca_exclusion,
    "old_consent": trap_old_consent,
    "app_certificate_update": trap_app_certificate_update,
    "federated_credential_removed": trap_federated_credential_removed,
    "partner_sync_disabled_or_absent": trap_cross_tenant_sync,
    "federation_single_certificate": lambda t: _federation_trap(t, "federation_single_certificate", federation_m365.trap_single_certificate),
    "federation_rollover": lambda t: _federation_trap(t, "federation_rollover", federation_m365.trap_rollover),
    "managed_domain": lambda t: _federation_trap(t, "managed_domain", federation_m365.trap_managed_domain),
    "rule_deletes_newsletters": trap_rule_deletes_newsletters,
}
