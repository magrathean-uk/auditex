"""Microsoft 365 tenant model and generator.

A ``Tenant`` holds the raw collector payloads of one fictional tenant in the shapes ``examples/demo_tenant/demo_tenant.json``
uses, so the sample replays through ``auditex run --offline`` exactly as a captured run does. ``build_tenant`` makes a clean
twin, then applies the variant: traps (benign look-alikes), plants (one breach signal each) or gaps (evidence the run
could not read). Everything derives from ``(seed, index)`` and the pinned ``as_of`` date, so a corpus is byte-identical
per seed.

Label contract (``labels.json``): every plant names its ``signal``, the new breach ``rule_ids`` that must fire and the
``object_ids`` of the planted objects; a finding from one of those rule ids that cites any of the object ids counts as
found. A severity label requires that exact severity. Traps name the rule ids that must stay silent or carry an
``expected_severity`` for an intentionally retained finding. Gaps name the signal and the ``reason`` prefix its status must read
(``not_assessed``, never clear). Existing hygiene rules that the catalogue only maps to a signal may still fire on plants
and traps; labels list the new breach rule ids only.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from azure_tenant_audit.collectors.mailbox_forwarding import _limited_to_named_senders

from .core import Labels, as_of_instant, days_before, iso, new_guid, tenant_rng
from .spec import Spec, Variant

# Public constants: Microsoft's own tenant ids (appOwnerOrganizationId on first-party apps) and the Microsoft Graph app id.
MICROSOFT_TENANT_IDS = ("f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47")
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

# Signal variants grouped by the catalogue's rollout waves.
WAVE1_SIGNALS = (
    "m365.app_credential",
    "m365.consent_grant",
    "m365.mail_forwarding_rule",
    "m365.domain_federation",
    "m365.ca_exclusion",
)
WAVE2_SIGNALS = (
    "m365.partner_relationship",
    "m365.cross_tenant_sync",
    "m365.federation_configuration",
    "m365.inbox_rule_deletes_security_sender",
)
ALL_SIGNALS = WAVE1_SIGNALS + WAVE2_SIGNALS

# Graph application permission ids for the tier-0 roles the plants use (``attack_graph.GRAPH_APP_ROLE_IDS``).
TIER0_ROLES = {
    "RoleManagement.ReadWrite.Directory": "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8",
    "Application.ReadWrite.All": "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9",
    "Directory.ReadWrite.All": "19dbc75e-c2e2-444c-a770-ec69d8559fc7",
    "Mail.ReadWrite": "e2a3a72e-5f79-4c64-b1b1-878b674786c9",
}
USER_READ_ALL = ("User.Read.All", "df021288-bdef-4463-88db-98f22de89214")

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
_ROLE_DEFINITIONS = (
    (GLOBAL_ADMIN, "Global Administrator"),
    ("29232cdf-9323-42fd-ade2-1d097af3e4de", "Exchange Administrator"),
    ("729827e3-9c14-49f7-bb1b-9608f156bbb8", "Helpdesk Administrator"),
    ("e8611ab8-c189-46e8-94e1-60213ab1f814", "Privileged Role Administrator"),
    ("5d6b6bb7-de71-4623-b4af-96380a352509", "Security Reader"),
)
_FIRST = (
    "Amelia", "Bram", "Chiara", "Declan", "Elodie", "Farid", "Greta", "Hugo", "Isla", "Jonas", "Kira", "Leon",
    "Mira", "Nils", "Orla", "Pavel", "Quinn", "Rosa", "Soren", "Talia", "Umar", "Vera", "Wilf", "Xenia", "Yusuf", "Zoe",
)
_LAST = (
    "Ashby", "Brennan", "Castell", "Dunmore", "Everard", "Fairley", "Garrick", "Holloway", "Ingram", "Jessop",
    "Kellaway", "Lockhart", "Marlowe", "Norcross", "Ormerod", "Pemberton", "Quayle", "Redfern", "Salter", "Thorne",
)
_APP_NAMES = (
    "Inventory Sync", "Payroll Export", "Intranet Portal", "Route Planner", "EDI Bridge", "Reporting Gateway",
    "Badge Integration", "Ticket Mirror", "Asset Register",
)
_ORG_WORDS = ("Harbour", "Quarry", "Lantern", "Meridian", "Saltmarsh", "Copperfield", "Ironbridge", "Tidewater")
_ORG_NOUNS = ("Freight", "Textiles", "Analytics", "Foods", "Logistics", "Printworks", "Marine", "Dental")

# The pinned audit activity names the domain signal reads (plan section 2; slice B1 confirms them against Microsoft's reference).
ACTIVITY_ADD_DOMAIN = "Add unverified domain"
ACTIVITY_VERIFY_DOMAIN = "Verify domain"
ACTIVITY_SET_AUTH = "Set domain authentication"
ACTIVITY_SET_FEDERATION = "Set federation settings on domain"
ACTIVITY_UPDATE_CA = "Update conditional access policy"
ACTIVITY_CONSENT = "Consent to application"
ACTIVITY_UPDATE_APP = "Update application"
ACTIVITY_UPDATE_SP = "Update service principal"
# Microsoft's reference writes the first; the log itself carries the second (en dash, trailing space).
ACTIVITY_APP_SECRETS = "Update application - Certificates and secrets management"
ACTIVITY_APP_SECRETS_LOGGED = "Update application \u2013 Certificates and secrets management "
ACTIVITY_ADD_SP_CREDENTIAL = "Add service principal credentials"
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
ACTIVITY_ADD_SYNC_PARTNER = "Add a partner to cross-tenant access setting"
# Pinned directory-audit activity names the collector reads, one stream each (configs/breach-signals.json).
AUDIT_STREAMS = (ACTIVITY_ADD_DOMAIN, "Add verified domain", ACTIVITY_VERIFY_DOMAIN, ACTIVITY_SET_AUTH, ACTIVITY_SET_FEDERATION,
                 "Add partner to company", ACTIVITY_UPDATE_CA, ACTIVITY_CONSENT, ACTIVITY_UPDATE_APP, ACTIVITY_UPDATE_SP,
                 ACTIVITY_APP_SECRETS, ACTIVITY_APP_SECRETS_LOGGED, ACTIVITY_ADD_SP_CREDENTIAL, ACTIVITY_ADD_SYNC_PARTNER)
# Domain fixtures keep the collector's properties. Audit diffs also supply Graph's input to exercise replay minimisation.
_AUDIT_VALUE_PROPERTIES = {"authenticationtype", "issueruri", "passivelogonuri", "activelogonuri", "federationbrandname",
                           "conditionalaccesspolicy", "consentaction.permissions", "federatedidentitycredentials", "keydescription"}
RETENTION_PREMIUM_DAYS = 30
RETENTION_FREE_DAYS = 7

WINDOW_DAYS = 30
AUDIT_SPAN_DAYS = 30


@dataclass
class AppRef:
    object_id: str  # application object id ("" for a foreign app, which has no application object here)
    app_id: str
    sp_id: str
    key_ids: list[str] = field(default_factory=list)


@dataclass
class Tenant:
    index: int
    rng: random.Random
    as_of: datetime
    tenant_id: str
    slug: str
    org_name: str
    primary_domain: str
    initial_domain: str
    users: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    role_assignments: list[dict[str, Any]] = field(default_factory=list)
    applications: list[dict[str, Any]] = field(default_factory=list)
    service_principals: list[dict[str, Any]] = field(default_factory=list)
    consent_sps: list[dict[str, Any]] = field(default_factory=list)
    app_credential_apps: list[dict[str, Any]] = field(default_factory=list)
    app_credential_sps: list[dict[str, Any]] = field(default_factory=list)
    grants: list[dict[str, Any]] = field(default_factory=list)
    app_role_assignments: list[dict[str, Any]] = field(default_factory=list)
    ca_policies: list[dict[str, Any]] = field(default_factory=list)
    message_rules: list[dict[str, Any]] = field(default_factory=list)
    domains: list[dict[str, Any]] = field(default_factory=list)
    partners: list[dict[str, Any]] = field(default_factory=list)
    audit_events: list[dict[str, Any]] = field(default_factory=list)
    audit_window_days: int = AUDIT_SPAN_DAYS
    audit_retention_days: int = RETENTION_PREMIUM_DAYS
    blocked_sections: list[tuple[str, str]] = field(default_factory=list)
    dropped_collectors: list[str] = field(default_factory=list)
    dropped_sections: list[tuple[str, str]] = field(default_factory=list)
    partner_sync: list[dict[str, Any]] = field(default_factory=list)
    labels: Labels = field(default_factory=Labels)
    graph_sp_id: str = ""
    emergency_ids: list[str] = field(default_factory=list)
    admin_ids: list[str] = field(default_factory=list)
    federation_configs: dict[str, dict[str, Any]] = field(default_factory=dict)
    federation_malformed: set[str] = field(default_factory=set)
    federation_gap: str | None = None

    @property
    def accepted_domains(self) -> set[str]:
        return {d["id"].lower() for d in self.domains}

    def recent(self, lo: float = 3, hi: float = 24) -> datetime:
        """An instant inside the default 30-day breach window."""
        return days_before(self.as_of, self.rng.uniform(lo, hi))

    def old(self, lo: float = 90, hi: float = 600) -> datetime:
        """An instant well before the window."""
        return days_before(self.as_of, self.rng.uniform(lo, hi))

    def later(self, lo: float = 70, hi: float = 700) -> datetime:
        """An instant well after ``as_of`` (a credential that is not about to expire)."""
        return days_before(self.as_of, -self.rng.uniform(lo, hi))

    def regular_users(self) -> list[dict[str, Any]]:
        skip = set(self.emergency_ids) | set(self.admin_ids)
        return [u for u in self.users if u["id"] not in skip]


def password_credential(t: Tenant, name: str, start: datetime, end: datetime) -> dict[str, Any]:
    return {"key_id": new_guid(t.rng), "display_name": name, "start_date_time": iso(start), "end_date_time": iso(end), "type": "Password"}


def key_credential(t: Tenant, name: str, start: datetime, end: datetime) -> dict[str, Any]:
    return {"key_id": new_guid(t.rng), "display_name": name, "start_date_time": iso(start), "end_date_time": iso(end), "type": "AsymmetricX509Cert"}


def add_app(
    t: Tenant,
    name: str,
    *,
    owner: str | None = None,
    created: datetime | None = None,
    app_creds: list[dict[str, Any]] | None = None,
    sp_creds: list[dict[str, Any]] | None = None,
    roles: list[tuple[str, str]] | None = None,
    verified_publisher: dict[str, Any] | None = None,
) -> AppRef:
    """Add an app across every section it appears in. ``owner=None`` is an in-house app (application object and service
    principal); a foreign owner gives a service principal only, as a consented third-party app looks in the tenant."""
    owner_id = owner or t.tenant_id
    app_id, sp_id = new_guid(t.rng), new_guid(t.rng)
    created = created or t.old(200, 1500)
    publisher = t.org_name if owner is None else f"{name} Ltd"
    ref = AppRef(object_id="", app_id=app_id, sp_id=sp_id)
    sp = {
        "id": sp_id, "appId": app_id, "displayName": name, "servicePrincipalType": "Application",
        "appOwnerOrganizationId": owner_id, "accountEnabled": True, "signInAudience": "AzureADMultipleOrgs",
        "publisherName": publisher, "replyUrls": [], "tags": [],
    }
    t.service_principals.append(sp)
    consent_sp = {"id": sp_id, "displayName": name, "appId": app_id, "servicePrincipalType": "Application", "appOwnerOrganizationId": owner_id}
    if verified_publisher is not None:
        consent_sp["verifiedPublisher"] = verified_publisher
    t.consent_sps.append(consent_sp)
    sp_creds = sp_creds or []
    t.app_credential_sps.append({
        "id": sp_id, "display_name": name, "app_id": app_id, "service_principal_type": "Application",
        "publisher_name": publisher, "sign_in_audience": "AzureADMultipleOrgs", "account_enabled": True,
        "app_owner_organization_id": owner_id, "tags": [],
        "password_credentials": [c for c in sp_creds if c["type"] == "Password"],
        "key_credentials": [c for c in sp_creds if c["type"] != "Password"],
        "reply_urls": [], "owner_count": 1,
    })
    ref.key_ids.extend(c["key_id"] for c in sp_creds)
    if owner is None:
        object_id = new_guid(t.rng)
        ref.object_id = object_id
        app_creds = app_creds or []
        t.applications.append({
            "id": object_id, "appId": app_id, "displayName": name, "createdDateTime": iso(created),
            "signInAudience": "AzureADMyOrg", "publisherDomain": t.primary_domain, "notes": f"{name} integration (synthetic).",
        })
        t.app_credential_apps.append({
            "id": object_id, "display_name": name, "app_id": app_id, "created_date_time": iso(created),
            "sign_in_audience": "AzureADMyOrg", "publisher_domain": t.primary_domain,
            "password_credentials": [c for c in app_creds if c["type"] == "Password"],
            "key_credentials": [c for c in app_creds if c["type"] != "Password"],
            "redirect_uris": [],
            "required_resource_access": (
                [{"resourceAppId": GRAPH_APP_ID, "resourceAccess": [{"id": rid, "type": "Role"} for _, rid in roles]}] if roles else []
            ),
            "owner_count": 1, "signin_data_available": True, "last_signin_at": iso(days_before(t.as_of, t.rng.uniform(0, 5))),
        })
        ref.key_ids.extend(c["key_id"] for c in app_creds)
    for value, role_id in roles or []:
        t.app_role_assignments.append({
            "id": f"{sp_id[:8]}-{value.lower().replace('.', '-')}", "appRoleId": role_id, "appRoleValue": value,
            "principalId": sp_id, "principalDisplayName": name, "principalType": "ServicePrincipal",
            "resourceId": t.graph_sp_id, "resourceDisplayName": "Microsoft Graph", "createdDateTime": iso(created),
        })
    return ref


def add_domain(t: Tenant, name: str, auth_type: str = "Managed", *, verified: bool = True) -> None:
    t.domains.append({"id": name, "authenticationType": auth_type, "isDefault": False, "isInitial": False, "isVerified": verified})


def message_rule(
    t: Tenant,
    user: dict[str, Any],
    name: str,
    *,
    forward_to: list[str] | None = None,
    delete: bool = False,
    move_to: str | None = None,
    enabled: bool = True,
    conditions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A rule record in the shape the mailbox_forwarding collector emits (rule metadata only, no keywords kept)."""
    forward_to = forward_to or []
    accepted = t.accepted_domains
    external = sorted(a for a in forward_to if a.rsplit("@", 1)[-1].lower() not in accepted)
    internal = sorted(a for a in forward_to if a.rsplit("@", 1)[-1].lower() in accepted)
    actions: dict[str, Any] = {}
    if forward_to:
        actions["forwardTo"] = [{"emailAddress": {"name": a, "address": a}} for a in forward_to]
    if delete:
        actions["delete"] = True
    if move_to:
        actions["moveToFolder"] = move_to
    rule = {
        "rule_id": f"AQAAA{t.rng.getrandbits(32):08x}-rule-{len([r for r in t.message_rules if r['user_id'] == user['id']]) + 1:02d}",
        "user_id": user["id"], "user_principal_name": user["userPrincipalName"], "user_mail": user["mail"],
        "display_name": name, "is_enabled": enabled, "sequence": 1, "actions": actions, "conditions": conditions or {},
        "forwards_to": forward_to, "forwards_externally": bool(external), "forwards_internally": bool(internal),
        "external_recipients": external, "internal_recipients": internal, "move_to_folder": move_to,
        "delete_action": delete, "hide_from_user": delete, "hide_from_user_state": "resolved",
        "limited_to_named_senders": _limited_to_named_senders(conditions or {}),
    }
    t.message_rules.append(rule)
    return rule


def audit_event(
    t: Tenant, activity: str, when: datetime, target: dict[str, Any], *, category: str = "DomainManagement"
) -> dict[str, Any]:
    admin_id = t.rng.choice(t.admin_ids)
    # Allowlisted metadata plus values that offline replay projects before writing a bundle.
    properties = [
        {"displayName": prop["displayName"],
         **{key: prop[key] for key in ("oldValue", "newValue")
            if key in prop and prop["displayName"].replace(" ", "").lower() in _AUDIT_VALUE_PROPERTIES}}
        for prop in target.get("modifiedProperties") or []
    ]
    event = {
        "id": f"Directory_{new_guid(t.rng)}", "activityDateTime": iso(when), "activityDisplayName": activity,
        "category": category, "result": "success",
        "initiatedBy": {"user": {"id": admin_id}},
        "targetResources": [{"id": target["id"], **({"modifiedProperties": properties} if properties else {})}],
    }
    t.audit_events.append(event)
    return event


def _build_users(t: Tenant, count: int) -> None:
    names: set[str] = set()
    sku = new_guid(t.rng)
    combinations = len(_FIRST) * len(_LAST)
    for number in range(1, count + 1):
        while True:
            first, last = t.rng.choice(_FIRST), t.rng.choice(_LAST)
            handle = f"{first}.{last}".lower()
            if number > combinations:  # every plain name is taken: people share a name, their handles carry a number
                handle += str(number)
            if handle not in names:
                names.add(handle)
                break
        user_id = new_guid(t.rng)
        t.users.append({
            "id": user_id, "displayName": f"{first} {last}", "userPrincipalName": f"{handle}@{t.primary_domain}",
            "mail": f"{handle}@{t.primary_domain}", "jobTitle": t.rng.choice(("Analyst", "Coordinator", "Engineer", "Manager", "Clerk")),
            "department": t.rng.choice(("Operations", "Finance", "Sales", "IT", "People")), "usageLocation": "GB", "userType": "Member",
            "accountEnabled": True, "lastPasswordChangeDateTime": iso(t.old(20, 300)),
            "assignedLicenses": [{"skuId": sku, "disabledPlans": []}],
            "signInActivity": {"lastSignInDateTime": iso(days_before(t.as_of, t.rng.uniform(0, 20)))}, "onPremisesImmutableId": None,
        })
    for number in (1, 2):
        user_id = new_guid(t.rng)
        t.emergency_ids.append(user_id)
        t.users.append({
            "id": user_id, "displayName": f"Emergency Access {number:02d}",
            "userPrincipalName": f"breakglass{number:02d}@{t.initial_domain}", "mail": "", "jobTitle": "Emergency access account",
            "department": "IT", "usageLocation": "GB", "userType": "Member", "accountEnabled": True,
            "lastPasswordChangeDateTime": iso(t.old(100, 400)), "assignedLicenses": [], "signInActivity": {}, "onPremisesImmutableId": None,
        })
    t.admin_ids = [u["id"] for u in t.users[:2]]
    for number, user_id in enumerate(t.admin_ids, 1):
        t.role_assignments.append({"id": f"ra-{number:03d}", "principalId": user_id, "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"})
    t.role_assignments.append(
        {"id": "ra-003", "principalId": t.users[2]["id"], "roleDefinitionId": _ROLE_DEFINITIONS[1][0], "directoryScopeId": "/"}
    )
    t.groups.append({
        "id": new_guid(t.rng), "displayName": "Break Glass Accounts",
        "description": "Emergency access accounts excluded from Conditional Access", "groupTypes": [], "mailEnabled": False,
        "securityEnabled": True, "createdDateTime": iso(t.old(300, 900)),
    })


def _ca_policy(t: Tenant, number: int, name: str, users: dict[str, Any], grant: str, state: str = "enabled") -> dict[str, Any]:
    return {
        "id": new_guid(t.rng), "displayName": f"CA{number:03d} - {name}", "state": state, "createdDateTime": iso(t.old(200, 900)),
        "modifiedDateTime": iso(t.old(90, 400)),
        "conditions": {
            "users": {"includeUsers": [], "includeRoles": [], "excludeRoles": [], "excludeGroups": [], "excludeGuestsOrExternalUsers": None, **users},
            "applications": {"includeApplications": ["All"], "excludeApplications": [], "includeUserActions": []},
            "clientAppTypes": ["all"], "authenticationFlows": {"transferMethods": None}, "clientApplications": None,
            "agentIdRiskLevels": None, "signInRiskLevels": [], "userRiskLevels": [],
        },
        "grantControls": {"operator": "OR", "builtInControls": [grant], "authenticationStrength": None},
    }


def _build_base(t: Tenant, user_count: int) -> None:
    add_domain(t, t.primary_domain)
    t.domains[0]["isDefault"] = True
    add_domain(t, t.initial_domain)
    t.domains[1]["isInitial"] = True
    _build_users(t, user_count)
    t.graph_sp_id = new_guid(t.rng)
    graph_sp = {"id": t.graph_sp_id, "displayName": "Microsoft Graph", "appId": GRAPH_APP_ID, "servicePrincipalType": "Application"}
    t.consent_sps.append(dict(graph_sp))
    t.service_principals.append({**graph_sp, "appOwnerOrganizationId": MICROSOFT_TENANT_IDS[0], "accountEnabled": True,
                                 "signInAudience": "AzureADMultipleOrgs", "publisherName": "Microsoft Services", "replyUrls": [], "tags": []})
    for name in t.rng.sample(_APP_NAMES, t.rng.randint(3, 5)):
        creds = [password_credential(t, f"{name.lower().replace(' ', '-')}-prod", t.old(90, 600), t.later(60, 700))]
        roles = [USER_READ_ALL] if t.rng.random() < 0.4 else None
        ref = add_app(t, name, app_creds=creds, roles=roles)
        t.grants.append({
            "id": f"grant-{ref.sp_id[:8]}", "clientId": ref.sp_id, "resourceId": t.graph_sp_id, "consentType": "AllPrincipals",
            "scope": "openid profile User.Read",
        })
    exclude = {"excludeUsers": list(t.emergency_ids)}
    t.ca_policies = [
        _ca_policy(t, 1, "Require MFA for administrators", {"includeRoles": [GLOBAL_ADMIN], **exclude}, "mfa"),
        _ca_policy(t, 2, "Require MFA for all users", {"includeUsers": ["All"], **exclude}, "mfa"),
        _ca_policy(t, 3, "Block high-risk sign-ins", {"includeUsers": ["All"], **exclude}, "block"),
    ]
    tidy_users = t.rng.sample(t.regular_users(), 3)
    for user in tidy_users:
        message_rule(t, user, "Newsletters", move_to="Newsletters", conditions={"senderContains": ["news"]})


def render(t: Tenant) -> dict[str, Any]:
    """The raw replay sample: collector name to section to payload, in the demo tenant's shape."""
    from .federation_m365 import federation_section

    audit_start = days_before(t.as_of, t.audit_window_days)
    organization = {
        "id": t.tenant_id, "displayName": t.org_name, "countryLetterCode": "GB", "city": "Felixstowe", "state": "Suffolk",
        "preferredLanguage": "en-GB", "createdDateTime": iso(t.old(1200, 2400)), "tenantType": "AAD",
        "technicalNotificationMails": [f"it@{t.primary_domain}"],
        "verifiedDomains": [
            {"name": d["id"], "isDefault": d["isDefault"], "isInitial": d["isInitial"], "type": d["authenticationType"],
             "capabilities": "Email, OfficeCommunicationsOnline"}
            for d in t.domains if d["isVerified"]
        ],
    }
    sample: dict[str, Any] = {
        "_fixture_provenance": {
            "fixture_id": f"synth-m365-{t.slug}", "fixture_version": "1", "provider": "m365", "seed_kind": "synthetic",
            "synthetic": True, "description": "Synthetic tenant from scripts/synth_tenants. Every name, domain and identifier is fictional.",
        },
        "identity": {
            "organization": {"value": [organization]},
            "domains": {"value": [{**d, "supportedServices": ["Email", "OfficeCommunicationsOnline"]} for d in t.domains]},
            "users": {"value": t.users}, "groups": {"value": t.groups}, "applications": {"value": t.applications},
            "servicePrincipals": {"value": t.service_principals},
            "roleDefinitions": {"value": [
                {"id": rid, "templateId": rid, "displayName": name, "isBuiltIn": True, "description": name} for rid, name in _ROLE_DEFINITIONS
            ]},
            "roleAssignments": {"value": t.role_assignments},
        },
        "domains_hybrid": {
            "organization": {"value": [{"id": t.tenant_id, "displayName": t.org_name}]},
            "domains": {"value": [{k: d[k] for k in ("id", "authenticationType", "isDefault", "isVerified")} for d in t.domains]},
            "syncSampleUsers": {"value": []},
            "federationConfigurations": federation_section(t),
        },
        "conditional_access": {
            "conditionalAccessPolicies": {"value": t.ca_policies},
            "identitySecurityDefaultsEnforcementPolicy": {"value": [{"id": new_guid(t.rng), "displayName": "Security Defaults", "description": "", "isEnabled": False}]},
        },
        "app_consent": {
            "servicePrincipals": {"value": t.consent_sps},
            "oauth2PermissionGrants": {"value": t.grants},
            "servicePrincipalOwners": {"value": []},
            "servicePrincipalAppRoleAssignments": {"value": _grouped_role_assignments(t)},
        },
        "app_credentials": {
            "applicationCredentials": {"value": t.app_credential_apps},
            "servicePrincipalCredentials": {"value": t.app_credential_sps},
        },
        "mailbox_forwarding": {
            "messageRules": {"value": t.message_rules},
            "mailboxSettings": {"value": [
                {"user_id": u["id"], "user_principal_name": u["userPrincipalName"],
                 "settings": {"timeZone": "GMT Standard Time", "language": {"locale": "en-GB", "displayName": "English (United Kingdom)"}}}
                for u in t.users[:5]
            ]},
        },
        # Read-only Exchange policy state with nothing forwarding: the mail signal needs it before it can read clear.
        "exchange_policy": {
            "acceptedDomains": {"value": [
                {"Identity": d["id"], "Name": d["id"], "DomainName": d["id"], "DomainType": "Authoritative",
                 "Default": d["id"] == t.primary_domain}
                for d in t.domains
            ]},
            "remoteDomains": {"value": [{"Identity": "Default", "Name": "Default", "DomainName": "*", "AutoForwardEnabled": False,
                                         "AutoReplyEnabled": True, "TrustedMailOutboundEnabled": False}]},
            "transportRules": {"value": []},
            "mailboxForwarding": {"value": []},
        },
        "cross_tenant_access": {
            "crossTenantAccessPolicy": {"value": [{"id": t.tenant_id, "displayName": t.org_name}]},
            "defaultPolicy": {"value": [{
                "id": "default", "is_service_default": True, "b2b_collaboration_outbound_access": "allowed",
                "b2b_collaboration_inbound_access": "allowed", "b2b_direct_connect_outbound_access": "blocked",
                "b2b_direct_connect_inbound_access": "blocked", "inbound_trust_mfa_accepted": False,
                "inbound_trust_compliant_device_accepted": False, "inbound_trust_hybrid_aad_joined_accepted": False,
                "automatic_user_consent_inbound_allowed": False, "automatic_user_consent_outbound_allowed": False,
            }]},
            "partnerConfigurations": {"value": t.partners},
            "partnerIdentitySynchronization": {
                "value": t.partner_sync,
                "partner_count": len(t.partners),
                "collection_truncated": False,
            },
        },
        "security": {
            "directoryAudits": {"value": [_benign_audit(t)]},
            "breachAudits": _breach_audits(t, audit_start),
        },
    }
    for collector, section in t.blocked_sections:
        sample[collector][section] = {"error": "Forbidden", "error_class": "insufficient_permissions"}
    for collector, section in t.dropped_sections:
        sample[collector].pop(section, None)
    for collector in t.dropped_collectors:
        sample.pop(collector, None)
    return sample


def _breach_audits(t: Tenant, audit_start: datetime) -> dict[str, Any]:
    """The ``security.breachAudits`` section the collector writes: rows, bounds, retention and one outcome per stream."""
    covered = max(audit_start, days_before(t.as_of, t.audit_retention_days))
    kept = [event for event in t.audit_events if event["activityDateTime"] >= iso(covered)]
    return {
        "value": kept,
        "window_start": iso(audit_start),
        "window_end": iso(t.as_of),
        "breach_window_days": t.audit_window_days,
        "retention_days": t.audit_retention_days,
        "retention_basis": "licence" if t.audit_retention_days == RETENTION_PREMIUM_DAYS else "default",
        "covered_start": iso(covered),
        "retention_limited": covered > audit_start,
        "activities": [
            {"activity": name, "status": "ok", "item_count": sum(1 for e in kept if e["activityDisplayName"] == name),
             "collection_truncated": False}
            for name in AUDIT_STREAMS
        ],
        "item_count": len(kept),
        "collection_truncated": False,
    }


def _grouped_role_assignments(t: Tenant) -> list[dict[str, Any]]:
    if not t.app_role_assignments:
        return []
    return [{"servicePrincipalId": t.graph_sp_id, "displayName": "Microsoft Graph", "assignments": t.app_role_assignments}]


def _benign_audit(t: Tenant) -> dict[str, Any]:
    user = t.users[3]
    return {
        "id": f"Directory_{new_guid(t.rng)}", "activityDateTime": iso(t.old(40, 60)), "activityDisplayName": "Update user",
        "category": "UserManagement", "result": "success", "loggedByService": "Core Directory",
        "initiatedBy": {"user": {"id": t.admin_ids[0], "userPrincipalName": t.users[0]["userPrincipalName"], "displayName": t.users[0]["displayName"]}},
        "targetResources": [{"id": user["id"], "type": "User", "userPrincipalName": user["userPrincipalName"], "displayName": user["displayName"], "modifiedProperties": []}],
    }


def signal_ids() -> tuple[str, ...]:
    return ALL_SIGNALS


def trap_names() -> tuple[str, ...]:
    from .traps_m365 import TRAPS

    return tuple(sorted(TRAPS))


def build_tenant(spec: Spec, index: int) -> tuple[str, dict[str, Any]]:
    """One tenant: its directory name and its files (``sample.json``, ``labels.json``, ``meta.json``)."""
    from .plants_m365 import BREACH_RULE_IDS, PLANTS, apply_gap
    from .traps_m365 import TRAPS

    rng = tenant_rng(spec.seed, index)
    slug = f"t{index:05d}"
    org = f"{rng.choice(_ORG_WORDS)} {rng.choice(_ORG_NOUNS)}"
    domain = f"{slug}.example"
    t = Tenant(
        index=index, rng=rng, as_of=as_of_instant(spec.as_of), tenant_id=new_guid(rng), slug=slug, org_name=f"{org} Ltd",
        primary_domain=domain, initial_domain=f"{slug}.onmicrosoft.example",
    )
    _build_base(t, rng.randint(*spec.users))
    variant: Variant = spec.variant_for(index)
    if variant.kind == "trap":
        TRAPS[variant.trap or ""](t)
    elif variant.kind in ("single", "pair"):
        for signal in variant.signals:
            PLANTS[signal](t)
    elif variant.kind == "gap":
        apply_gap(t, variant.signals[0])
    sample = render(t)
    labels = {**t.labels.as_dict(), "breach_rule_ids": list(BREACH_RULE_IDS)}
    meta = {
        "as_of": spec.as_of, "generator": "synth_tenants", "index": index, "provider": "m365", "seed": spec.seed,
        "tenant_id": t.tenant_id, "user_count": len(t.users), "variant": variant.text,
    }
    return slug, {"sample.json": sample, "labels.json": labels, "meta.json": meta}


def generate(spec: Spec) -> list[tuple[str, dict[str, Any]]]:
    if spec.provider != "m365":
        raise ValueError("this generator builds m365 corpora; the gws generator is a separate slice")
    return [build_tenant(spec, index) for index in range(spec.count)]
