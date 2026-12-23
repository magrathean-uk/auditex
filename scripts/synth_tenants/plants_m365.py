"""Plants: one planted breach signal per function, each recording what must be found in ``t.labels``.

Every plant keeps its dates relative to ``as_of`` (inside the 30-day window for recent events, well outside it for the
rest) and names the breach rule ids it must raise. Planned signals supply context evidence through stubs.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from . import federation_m365
from .core import iso, new_guid
from .m365 import (
    ACTIVITY_ADD_DOMAIN,
    ACTIVITY_ADD_SYNC_PARTNER,
    ACTIVITY_APP_SECRETS_LOGGED,
    ACTIVITY_CONSENT,
    ACTIVITY_SET_AUTH,
    ACTIVITY_SET_FEDERATION,
    ACTIVITY_UPDATE_APP,
    ACTIVITY_UPDATE_CA,
    ACTIVITY_UPDATE_SP,
    ACTIVITY_VERIFY_DOMAIN,
    MICROSOFT_TENANT_IDS,
    RETENTION_FREE_DAYS,
    TIER0_ROLES,
    AppRef,
    Tenant,
    add_app,
    add_domain,
    audit_event,
    key_credential,
    message_rule,
    password_credential,
)

# Every active M365 breach rule id. Mapped hygiene rules are not listed.
BREACH_RULE_IDS = (
    "breach.first_party_sp_credential",
    "breach.sp_credential_added",
    "breach.privileged_app_credential_added",
    "breach.app_credential_added",
    "breach.unverified_app_high_scope_consent",
    "breach.inbox_rule_forward_and_hide",
    "breach.inbox_rule_obscure_name",
    "breach.domain_federation_changed",
    "breach.domain_added_recent",
    "breach.ca_exclusion_recent",
    "breach.partner_added_recent",
    "breach.consent_granted_recent",
    "breach.federated_credential_added",
    "breach.cross_tenant_sync_inbound",
    "breach.federation_config_suspicious",
    "breach.inbox_rule_deletes_security_sender",
)

HIGH_RISK_DELEGATED = ("Mail.ReadWrite", "Mail.Send", "Directory.ReadWrite.All", "full_access_as_user", "EWS.AccessAsUser.All")
FILES_READ_ALL = ("Files.Read.All", "01d4889c-1287-42c6-ac1f-5d1e02578ef6")
OBSCURE_NAMES = (".", "..", " ", ",", "...", "-")
_FIRST_PARTY_NAMES = ("Microsoft Substrate Management", "Microsoft Office 365 Portal", "Microsoft Intune Service Sync")
_THIRD_PARTY_NAMES = ("Mail Merge Pro", "QuickSign Connect", "ReplyBot for Outlook", "Calendar Bridge", "Inbox Zero Assistant")


def _plant(t: Tenant, signal: str, kind: str, rule_ids: list[str], object_ids: list[str]) -> dict[str, Any]:
    label = {"signal": signal, "kind": kind, "rule_ids": rule_ids, "object_ids": sorted(object_ids)}
    t.labels.plants.append(label)
    return label


def plant_app_credential(t: Tenant) -> None:
    kind = t.rng.choice(("first_party", "sp_credential", "privileged_app"))
    signal = "m365.app_credential"
    if kind == "first_party":
        owner = t.rng.choice(MICROSOFT_TENANT_IDS)
        cred = password_credential(t, "support-access", t.old(100, 400), t.later(60, 500))
        ref = add_app(t, t.rng.choice(_FIRST_PARTY_NAMES), owner=owner, sp_creds=[cred])
        _plant(t, signal, kind, ["breach.first_party_sp_credential"], [ref.sp_id, cred["key_id"]])
    elif kind == "sp_credential":
        cred = password_credential(t, "added-in-portal", t.recent(), t.later(60, 500))
        ref = add_app(t, f"{t.rng.choice(('Asset', 'Fleet', 'Depot'))} Tracker", sp_creds=[cred],
                      app_creds=[password_credential(t, "primary", t.old(100, 500), t.later(60, 500))])
        _plant(t, signal, kind, ["breach.sp_credential_added"], [ref.sp_id, cred["key_id"]])
    else:
        # A privileged app gets a new secret inside the window; the old secret is far from expiry, so it is not a rotation.
        new = password_credential(t, "ci-secret", t.recent(), t.later(60, 500))
        role = t.rng.choice(sorted(TIER0_ROLES))
        ref = add_app(t, f"{t.rng.choice(('Directory', 'Identity', 'Access'))} Automation",
                      app_creds=[password_credential(t, "primary", t.old(100, 500), t.later(90, 600)), new],
                      roles=[(role, TIER0_ROLES[role])])
        _plant(t, signal, kind, ["breach.privileged_app_credential_added"], [ref.object_id, new["key_id"]])
    plant_federated_credential(t)
    plant_ordinary_app_credential(t)
    plant_older_certificate(t)


def plant_ordinary_app_credential(t: Tenant) -> None:
    """A new secret on an application with no tier-0 role; the old secret is far from expiry, so it is not a rotation."""
    new = password_credential(t, "export-job", t.recent(), t.later(90, 500))
    ref = add_app(t, "Document Archive", roles=[FILES_READ_ALL],
                  app_creds=[password_credential(t, "primary", t.old(100, 500), t.later(90, 600)), new])
    label = _plant(t, "m365.app_credential", "ordinary_app", ["breach.app_credential_added"], [ref.object_id, new["key_id"]])
    label["severity"] = "medium"


def key_description(credentials: list[dict[str, Any]]) -> str:
    return json.dumps([
        f"[KeyIdentifier={cred['key_id']},KeyType={cred['type']},KeyUsage=Verify,DisplayName={cred['display_name']}]"
        for cred in credentials
    ])


def key_event(
    t: Tenant, activity: str, object_id: str, old: list[dict[str, Any]], new: list[dict[str, Any]],
) -> dict[str, Any]:
    return audit_event(t, activity, t.recent(), {
        "id": object_id,
        "modifiedProperties": [{"displayName": "KeyDescription", "oldValue": key_description(old), "newValue": key_description(new)}],
    }, category="ApplicationManagement")


def plant_older_certificate(t: Tenant) -> None:
    """A certificate issued long before the window and uploaded inside it: only the audit log shows it is new."""
    certificate = key_credential(t, "CN=build-agent", t.old(60, 200), t.later(90, 300))
    ref = add_app(t, "Build Agent Integration", app_creds=[certificate])
    key_event(t, ACTIVITY_APP_SECRETS_LOGGED, ref.object_id, [], [certificate])
    label = _plant(t, "m365.app_credential", "older_certificate", ["breach.app_credential_added"],
                   [ref.object_id, certificate["key_id"]])
    label["severity"] = "medium"


def plant_consent_grant(t: Tenant) -> None:
    name = t.rng.choice(_THIRD_PARTY_NAMES)
    ref = add_app(t, name, owner=new_guid(t.rng), verified_publisher=t.rng.choice(
        # Graph returns the object with null members for an unverified publisher; an absent key is an unread state.
        ({}, {"displayName": None, "verifiedPublisherId": None, "addedDateTime": None})))
    # Exercise matching when the saved delegated permission names use lower case.
    high_scopes = [scope.lower() for scope in t.rng.sample(HIGH_RISK_DELEGATED, 2)]
    scopes = ["openid", "profile", "offline_access", "User.Read", *high_scopes]
    grant_id = f"grant-{ref.sp_id[:8]}"
    grant = {"id": grant_id, "clientId": ref.sp_id, "resourceId": t.graph_sp_id, "consentType": "AllPrincipals", "scope": " ".join(scopes)}
    if t.rng.random() < 0.5:
        grant.update(consentType="Principal", principalId=t.rng.choice(t.regular_users())["id"])
    t.grants.append(grant)
    _plant(t, "m365.consent_grant", "unverified_high_scope", ["breach.unverified_app_high_scope_consent"], [ref.sp_id, grant_id])
    plant_recent_consent(t)
    plant_application_permission(t)


def plant_application_permission(t: Tenant) -> None:
    """An unverified third-party app that holds a mail permission of its own. Graph gives the role's id, not its name."""
    ref = add_app(t, "Mailbox Insights", owner=new_guid(t.rng), verified_publisher={},
                  roles=[("Mail.ReadWrite", TIER0_ROLES["Mail.ReadWrite"])])
    assignment = t.app_role_assignments[-1]
    del assignment["appRoleValue"]
    _plant(t, "m365.consent_grant", "application_permission", ["breach.unverified_app_high_scope_consent"],
           [ref.sp_id, assignment["id"]])


def plant_mail_forwarding_rule(t: Tenant) -> None:
    user = t.rng.choice(t.regular_users())
    signal = "m365.mail_forwarding_rule"
    if t.rng.random() < 0.5:
        target = f"{user['displayName'].split()[0].lower()}.private@freemail.example"
        rule = message_rule(t, user, t.rng.choice(("Invoices", "Archive", "Q4 forecasts")), forward_to=[target], delete=True)
        _plant(t, signal, "forward_and_hide", ["breach.inbox_rule_forward_and_hide"], [rule["rule_id"], user["id"]])
    else:
        rule = message_rule(t, user, t.rng.choice(OBSCURE_NAMES), delete=True, conditions={"subjectContains": ["invoice", "payment"]})
        _plant(t, signal, "obscure_name", ["breach.inbox_rule_obscure_name"], [rule["rule_id"]])

    # Hangul fillers and Braille blank. Each label cites the specific rule, even on a shared mailbox.
    for name in ("\u3164", "\uffa0", "\u115f", "\u1160", "\u2800"):
        rule = message_rule(t, user, name, delete=True, conditions={"subjectContains": ["invoice", "payment"]})
        _plant(t, signal, "obscure_name", ["breach.inbox_rule_obscure_name"], [rule["rule_id"]])


def plant_domain_federation(t: Tenant) -> None:
    signal = "m365.domain_federation"
    name = f"brand-{t.slug}.example"
    if t.rng.random() < 0.5:
        add_domain(t, name, "Federated")
        activity = t.rng.choice((ACTIVITY_SET_FEDERATION, ACTIVITY_SET_AUTH))
        event = audit_event(t, activity, t.recent(),
                            {"id": name, "type": "Domain", "displayName": name,
                             "modifiedProperties": [{"displayName": "AuthenticationType", "oldValue": "\"Managed\"", "newValue": "\"Federated\""}]})
        _plant(t, signal, "federation_change", ["breach.domain_federation_changed"], [name, event["id"]])
    else:
        add_domain(t, name)
        added = t.recent(8, 24)
        first = audit_event(t, ACTIVITY_ADD_DOMAIN, added, {"id": name, "type": "Domain", "displayName": name, "modifiedProperties": []})
        second = audit_event(t, ACTIVITY_VERIFY_DOMAIN, added + timedelta(hours=1), {"id": name, "type": "Domain", "displayName": name, "modifiedProperties": []})
        _plant(t, signal, "domain_added", ["breach.domain_added_recent"], [name, first["id"], second["id"]])


def plant_federation(t: Tenant) -> None:
    planted = federation_m365.plant_federation_configuration(t)
    _plant(t, federation_m365.SIGNAL, planted["kind"], planted["rule_ids"], planted["object_ids"])


def plant_ca_exclusion(t: Tenant) -> None:
    policy, other = t.rng.sample(t.ca_policies, 2)
    user = t.rng.choice(t.regular_users())
    old = list(policy["conditions"]["users"]["excludeUsers"])
    when = t.recent()
    ca_exclusion_change(t, policy, when, old, [*old, user["id"]])
    _plant(t, "m365.ca_exclusion", "user_excluded", ["breach.ca_exclusion_recent"], [policy["id"]])["severity"] = "high"
    other["conditions"]["users"]["excludeGuestsOrExternalUsers"] = {
        "guestOrExternalUserTypes": "b2bCollaborationGuest,serviceProvider", "externalTenants": None,
    }
    other["modifiedDateTime"] = iso(t.recent())
    _plant(t, "m365.ca_exclusion", "guests_excluded", ["breach.ca_exclusion_recent"], [other["id"]])["severity"] = "medium"


def ca_exclusion_change(
    t: Tenant, policy: dict[str, Any], when: datetime, old: list[str], new: list[str], *, unparsable: bool = False,
) -> None:
    def value(exclusions: list[str]) -> str:
        return json.dumps({"id": policy["id"], "conditions": {"users": {"excludeUsers": exclusions}}})

    policy["conditions"]["users"]["excludeUsers"] = new
    policy["modifiedDateTime"] = iso(when)
    audit_event(t, ACTIVITY_UPDATE_CA, when, {
        "id": policy["id"], "modifiedProperties": [{
            "displayName": "ConditionalAccessPolicy", "oldValue": "{invalid" if unparsable else value(old), "newValue": value(new),
        }],
    }, category="Policy")


SYNC_SIGNAL = "m365.cross_tenant_sync"
SYNC_RULE = "breach.cross_tenant_sync_inbound"


def add_sync_partner(t: Tenant, name: str, *, status: str = "read", allowed: bool | None = None) -> str:
    partner = new_guid(t.rng)
    t.partners.append(_partner(partner, name, service_provider=False))
    row: dict[str, Any] = {"tenant_id": partner, "read_status": status}
    if allowed is not None:
        row["is_sync_allowed"] = allowed
    t.partner_sync.append(row)
    return partner


def plant_cross_tenant_sync(t: Tenant) -> None:
    old_partner = add_sync_partner(t, "Existing Sister Company", allowed=True)
    new_partner = add_sync_partner(t, "New Sister Company", allowed=True)
    event = audit_event(t, ACTIVITY_ADD_SYNC_PARTNER, t.recent(), {"id": t.tenant_id}, category="CrossTenantAccessSettings")
    event["targetResources"][0]["modifiedProperties"] = [{"displayName": "tenantId", "newValue": new_partner}]
    _plant(t, SYNC_SIGNAL, "existing_partner_sync_allowed", [SYNC_RULE], [old_partner])
    _plant(t, SYNC_SIGNAL, "recent_partner_sync_allowed", [SYNC_RULE], [new_partner])


def _partner(partner_id: str, name: str, *, service_provider: bool) -> dict[str, Any]:
    return {
        "id": partner_id, "tenant_id": partner_id, "display_name": name, "is_service_provider": service_provider,
        "b2b_collaboration_outbound_access": "allowed", "b2b_collaboration_inbound_access": "allowed",
        "b2b_direct_connect_outbound_access": "blocked", "b2b_direct_connect_inbound_access": "blocked",
        "inbound_trust_mfa_accepted": False, "inbound_trust_compliant_device_accepted": False,
        "inbound_trust_hybrid_aad_joined_accepted": False,
    }


def plant_partner_relationship(t: Tenant) -> None:
    partner_id = new_guid(t.rng)
    t.partners.append(_partner(partner_id, "Managed Services Partner", service_provider=True))
    event = audit_event(t, "Add partner to company", t.recent(), {"id": partner_id}, category="DirectoryManagement")
    _plant(t, "m365.partner_relationship", "partner_added", ["breach.partner_added_recent"], [partner_id, event["id"]])


def plant_inbox_rule_deletes_security_sender(t: Tenant) -> None:
    user = t.rng.choice(t.regular_users())
    sender = f"security@{t.primary_domain}"
    rule = message_rule(t, user, "Security notices", delete=True, conditions={"senderContains": [sender]})
    _plant(t, "m365.inbox_rule_deletes_security_sender", "deletes_security_mail",
           ["breach.inbox_rule_deletes_security_sender"], [rule["rule_id"]])

PLANTS: dict[str, Callable[[Tenant], None]] = {
    "m365.app_credential": plant_app_credential,
    "m365.consent_grant": plant_consent_grant,
    "m365.mail_forwarding_rule": plant_mail_forwarding_rule,
    "m365.domain_federation": plant_domain_federation,
    "m365.ca_exclusion": plant_ca_exclusion,
    "m365.partner_relationship": plant_partner_relationship,
    "m365.cross_tenant_sync": plant_cross_tenant_sync,
    "m365.federation_configuration": plant_federation,
    "m365.inbox_rule_deletes_security_sender": plant_inbox_rule_deletes_security_sender,
}

# Required evidence per assessed signal: (collector, section) a run must read before the signal can read clear.
REQUIRED_SECTION = {
    "m365.app_credential": ("app_credentials", "applicationCredentials"),
    "m365.consent_grant": ("app_consent", "oauth2PermissionGrants"),
    "m365.mail_forwarding_rule": ("mailbox_forwarding", "messageRules"),
    "m365.domain_federation": ("security", "breachAudits"),
    "m365.ca_exclusion": ("conditional_access", "conditionalAccessPolicies"),
    "m365.partner_relationship": ("security", "breachAudits"),
    "m365.inbox_rule_deletes_security_sender": ("mailbox_forwarding", "messageRules"),
}


def apply_gap(t: Tenant, signal: str) -> None:
    """Remove, block or shorten the evidence a signal needs. The signal must then read not assessed (or partial for a
    retention-limited audit read), never clear; the label names the status and the reason prefix it must carry."""
    if signal == SYNC_SIGNAL:
        add_sync_partner(t, "Unreadable Partner", status="insufficient_permissions")
        t.labels.gaps.append({"signal": signal, "mode": "blocked", "status": "not_assessed", "reason": "insufficient_permissions"})
        return
    if signal == federation_m365.SIGNAL:
        t.labels.gaps.append(federation_m365.apply_federation_gap(t))
        return
    if signal not in REQUIRED_SECTION:
        t.labels.stubs.append({"signal": signal, "wave": 2, "gap": True})
        return
    collector, section = REQUIRED_SECTION[signal]
    modes = ["blocked", "absent"] + (["short_span"] if signal == "m365.domain_federation" else [])
    if signal == "m365.partner_relationship":
        modes = ["absent", "short_span"]
    mode = t.rng.choice(modes)
    if mode == "blocked":
        t.blocked_sections.append((collector, section))
        status, reason = "not_assessed", f"collector_blocked:{collector}"
    elif mode == "short_span":
        # Entra Free keeps directory audits 7 days: the 30-day window is read for its last 7 only (partial).
        t.audit_retention_days = RETENTION_FREE_DAYS
        status, reason = "partial", f"retention_limited:{RETENTION_FREE_DAYS}"
        if signal == "m365.partner_relationship":
            status, reason = "not_assessed", f"audit_span_short:{RETENTION_FREE_DAYS}"
    elif collector == "security":
        t.dropped_sections.append((collector, section))
        status, reason = "not_assessed", "section_absent"
    else:
        t.dropped_collectors.append(collector)
        status, reason = "not_assessed", "collector_not_run"
    t.labels.gaps.append({"signal": signal, "mode": mode, "status": status, "reason": reason})


def consent_event(t: Tenant, ref: AppRef, when: datetime, scopes: str) -> dict[str, Any]:
    value = (
        f"[] => [[Id: synthetic-grant, ClientId: {ref.sp_id}, PrincipalId: , ResourceId: {t.graph_sp_id}, "
        f"ConsentType: AllPrincipals, Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime ]]; "
    )
    event = audit_event(t, ACTIVITY_CONSENT, when, {
        "id": ref.sp_id,
        "type": "ServicePrincipal",
        "modifiedProperties": [{"displayName": "ConsentAction.Permissions", "oldValue": None, "newValue": json.dumps(value)}],
    }, category="ApplicationManagement")
    event["additionalDetails"] = [{"key": "AppId", "value": ref.app_id}]
    return event


def plant_recent_consent(t: Tenant) -> None:
    for scope, severity in (("User.Read Mail.Send", "high"), ("User.Read", "medium")):
        ref = add_app(t, "New consent integration")
        consent_event(t, ref, t.recent(), scope)
        label = _plant(t, "m365.consent_grant", f"recent_consent_{severity}", ["breach.consent_granted_recent"], [ref.sp_id])
        label["severity"] = severity


def federated_credential(t: Tenant) -> dict[str, Any]:
    credential_id = new_guid(t.rng)
    return {
        "Id": credential_id, "Issuer": "https://workloads.example/oidc", "Subject": f"synthetic:workload:{credential_id}",
        "Name": f"build-workload-{credential_id}", "Audiences": ["api://AzureADTokenExchange"],
    }


def federation_event(
    t: Tenant, activity: str, object_id: str, old: list[dict[str, Any]], new: list[dict[str, Any]],
) -> dict[str, Any]:
    return audit_event(t, activity, t.recent(), {
        "id": object_id,
        "modifiedProperties": [{"displayName": "FederatedIdentityCredentials", "oldValue": json.dumps(old), "newValue": json.dumps(new)}],
    }, category="ApplicationManagement")


def plant_federated_credential(t: Tenant) -> None:
    role = "RoleManagement.ReadWrite.Directory"
    privileged = add_app(t, "Directory automation workload", roles=[(role, TIER0_ROLES[role])])
    ordinary = add_app(t, "Build reporting workload")
    for activity, target, severity in (
        (ACTIVITY_UPDATE_APP, privileged.object_id, "high"),
        (ACTIVITY_UPDATE_SP, ordinary.sp_id, "medium"),
    ):
        old, new = federated_credential(t), federated_credential(t)
        federation_event(t, activity, target, [old], [old, new])
        label = _plant(t, "m365.app_credential", f"federated_credential_{severity}", ["breach.federated_credential_added"], [new["Id"]])
        label["severity"] = severity
