"""Google Workspace tenant model and generator.

Ported from the AIRR kit's ``gws_corpus.py`` (its seeding, unique slot tokens and sample layout), minus the attack-string
planting and the pinned value-rule setting pools: setting sections are left empty here (the SCuBA parity variants are a
separate family). A ``Tenant`` holds the raw collector payloads of one fictional Workspace in the shape of
``examples/google_workspace_sample.json``, so the sample replays through ``auditex google run --offline`` exactly as a
captured run does. ``build_tenant`` makes a clean twin, then applies the variant: traps (benign look-alikes), plants (one
breach signal each) or gaps (evidence the run could not read). Everything derives from ``(seed, index)`` and the pinned
``as_of`` date, so a corpus is byte-identical per seed.

The ``google_breach_events`` section holds raw Reports API activity rows of the pinned admin events, modelled on the
``google_setting_events`` rows (``id.time``, ``id.uniqueQualifier``, ``actor.email``, ``events[].name`` and
``events[].parameters``). Slice B5 owns the collector; it must confirm the section key, the parameter names and the
``window_start``/``window_end`` bounds at integration.

Label contract (``labels.json``): as for the M365 half. Plants name their ``signal``, the ``rule_ids`` that must fire and
the ``object_ids`` of the planted objects; traps name the rule ids that must stay silent; gaps name the signal and the
``reason`` prefix its status must read (``not_assessed``, never clear). ``breach_rule_ids`` lists the new ``google.breach_*``
rules; ``mapped_rule_ids`` lists the existing hygiene rules the catalogue maps to the Gmail forwarding signal (that signal
has no new rule).
"""
from __future__ import annotations

import random
import string
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .core import Labels, as_of_instant, days_before, iso, tenant_rng
from .spec import Spec, Variant

WAVE1_SIGNALS = ("gws.dwd_client", "gws.oauth_scope", "gws.gmail_forwarding_filter", "gws.super_admin")
ALL_SIGNALS = WAVE1_SIGNALS + ("gws.token_authorize_spread", "gws.filter_trashes_security_sender")

# The pinned admin events of the breach stream (plan section 2; slice B5 confirms them against the Reports API reference).
EVENT_AUTHORIZE = "AUTHORIZE_API_CLIENT_ACCESS"
EVENT_REMOVE = "REMOVE_API_CLIENT_ACCESS"
EVENT_GRANT_ADMIN = "GRANT_ADMIN_PRIVILEGE"
EVENT_ASSIGN_ROLE = "ASSIGN_ROLE"
SUPER_ADMIN_ROLE_NAME = "_SEED_ADMIN_ROLE"
BREACH_EVENTS = (EVENT_AUTHORIZE, EVENT_REMOVE, EVENT_GRANT_ADMIN, EVENT_ASSIGN_ROLE)

WINDOW_DAYS = 30
RETENTION_DAYS = 180  # Reports API admin activity retention is about six months
SHORT_SPAN_DAYS = 7
SCOPE_ROOT = "https://www.googleapis.com/auth/"

_FIRST = (
    "Anna", "Bence", "Chloe", "Dara", "Eszter", "Farid", "Greta", "Hugo", "Ines", "Jonas", "Kira", "Lukas",
    "Maja", "Nils", "Olga", "Pavel", "Rosa", "Sami", "Tilda", "Viktor", "Wen", "Yara", "Zoltan", "Amara",
)
_LAST = (
    "Kovacs", "Novak", "Moreau", "Schmidt", "Rossi", "Nagy", "Larsen", "Dubois", "Horvath", "Silva", "Brandt",
    "Varga", "Keller", "Fischer", "Szabo", "Lindqvist", "Okafor", "Marin", "Tanaka", "Weiss",
)
_DEPTS = (
    "Sales", "Finance", "Engineering", "Legal", "People", "Support", "Research", "Operations", "Marketing",
    "Facilities", "Students", "Contractors", "EMEA", "Board",
)
_WORDS = (
    "Payroll", "Roadmap", "Handbook", "Budget", "Contracts", "Offsite", "Minutes", "Pricing", "Rota", "Audit",
    "Onboarding", "Benefits", "Forecast", "Inventory", "Tender", "Brief",
)
_ORGS = (
    "northwind", "fabrikam", "tailspin", "litware", "proseware", "wingtip", "adatum", "lucerne", "coho",
    "fourthcoffee", "woodgrove", "alpine", "margie", "datum", "humongous", "blueyonder",
)
# Benign scopes only: a clean twin must stay quiet on the mapped OAuth hygiene rule too.
BENIGN_SCOPES = (
    f"{SCOPE_ROOT}calendar.readonly", f"{SCOPE_ROOT}contacts.readonly", f"{SCOPE_ROOT}userinfo.email", "openid", "email", "profile",
)
GROUP_ENUMS = {
    "whoCanJoin": ("ALL_IN_DOMAIN_CAN_JOIN", "INVITED_CAN_JOIN", "CAN_REQUEST_TO_JOIN"),
    "whoCanPostMessage": ("ALL_IN_DOMAIN_CAN_POST", "ALL_MEMBERS_CAN_POST", "ALL_MANAGERS_CAN_POST"),
    "messageModerationLevel": ("MODERATE_NONE", "MODERATE_NON_MEMBERS"),
    "whoCanViewGroup": ("ALL_IN_DOMAIN_CAN_VIEW", "ALL_MEMBERS_CAN_VIEW", "ALL_MANAGERS_CAN_VIEW"),
    "whoCanViewMembership": ("ALL_IN_DOMAIN_CAN_VIEW", "ALL_MEMBERS_CAN_VIEW", "ALL_MANAGERS_CAN_VIEW"),
}
_LOGIN_EVENTS = ("login_success", "login_failure", "logout")
_BENIGN_ADMIN_EVENTS = ("CREATE_USER", "CHANGE_PASSWORD", "ADD_GROUP_MEMBER", "CHANGE_APPLICATION_SETTING")


class Tokens:
    """Unique slot tokens: a 5-letter lowercase tag no other token has, recorded with its kind and field."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.used: set[str] = set()
        self.slots: list[dict[str, str]] = []

    def tag(self) -> str:
        while True:
            tag = "".join(self.rng.choice(string.ascii_lowercase) for _ in range(5))
            if tag not in self.used:  # every tag has the same length, so none can contain another
                self.used.add(tag)
                return tag

    def slot(self, value: str, kind: str, field_name: str) -> str:
        self.slots.append({"token": value, "kind": kind, "field": field_name})
        return value


def user_time(moment: datetime) -> str:
    """The millisecond form Directory uses for ``creationTime`` and ``lastLoginTime``."""
    return iso(moment).replace("Z", ".000Z")


@dataclass
class Tenant:
    index: int
    rng: random.Random
    tok: Tokens
    as_of: datetime
    slug: str
    domain: str
    customer: str
    other: str
    ous: list[dict[str, Any]] = field(default_factory=list)
    users: list[dict[str, Any]] = field(default_factory=list)
    roles: list[dict[str, Any]] = field(default_factory=list)
    assignments: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    members: list[dict[str, Any]] = field(default_factory=list)
    group_settings: list[dict[str, Any]] = field(default_factory=list)
    grants: list[dict[str, Any]] = field(default_factory=list)
    mailboxes: list[dict[str, Any]] = field(default_factory=list)
    logins: list[dict[str, Any]] = field(default_factory=list)
    admin_acts: list[dict[str, Any]] = field(default_factory=list)
    breach_events: list[dict[str, Any]] = field(default_factory=list)
    token_authorisations: list[dict[str, Any]] = field(default_factory=list)
    token_authorisations_capped: bool = False
    breach_span_days: int = RETENTION_DAYS
    sso: list[dict[str, Any]] = field(default_factory=list)
    mobiles: list[dict[str, Any]] = field(default_factory=list)
    blocked_sections: list[tuple[str, str]] = field(default_factory=list)
    dropped_collectors: list[str] = field(default_factory=list)
    dropped_sections: list[tuple[str, str]] = field(default_factory=list)
    single_mailbox: bool = False
    grant_errors: list[dict[str, Any]] = field(default_factory=list)
    labels: Labels = field(default_factory=Labels)

    @property
    def emails(self) -> list[str]:
        return [u["primaryEmail"] for u in self.users]

    def recent(self, lo: float = 3, hi: float = 24) -> datetime:
        """An instant inside the default 30-day breach window."""
        return days_before(self.as_of, self.rng.uniform(lo, hi), self.rng)

    def old(self, lo: float = 60, hi: float = 170) -> datetime:
        """An instant outside the window but inside the event retention."""
        return days_before(self.as_of, self.rng.uniform(lo, hi), self.rng)

    def long_ago(self, lo: float = 400, hi: float = 2800) -> datetime:
        """An account age: far older than any retention."""
        return days_before(self.as_of, self.rng.uniform(lo, hi), self.rng)

    def regular_users(self) -> list[dict[str, Any]]:
        return [u for u in self.users if not u["isAdmin"]]

    def super_admins(self) -> list[dict[str, Any]]:
        return [u for u in self.users if u["isAdmin"]]


def add_user(t: Tenant, *, admin: bool = False, created: datetime | None = None) -> dict[str, Any]:
    rng, tok = t.rng, t.tok
    first, last = rng.choice(_FIRST), rng.choice(_LAST)
    local = tok.slot(f"{first.lower()}.{last.lower()}-{tok.tag()}", "identifier", "users.primaryEmail")
    user = {
        "id": tok.slot(f"u-{tok.tag()}", "system", "users.id"), "primaryEmail": f"{local}@{t.domain}",
        "name": {"fullName": tok.slot(f"{first} {last} {tok.tag()}", "free", "users.name.fullName")},
        "isAdmin": admin, "isDelegatedAdmin": False, "isEnrolledIn2Sv": True, "isEnforcedIn2Sv": True,
        "suspended": False, "orgUnitPath": rng.choice(["/"] + [o["orgUnitPath"] for o in t.ous]),
        "lastLoginTime": user_time(days_before(t.as_of, rng.uniform(0.2, 20), rng)),
        "creationTime": user_time(created or t.long_ago()),
    }
    t.users.append(user)
    if admin:
        t.assignments.append({"roleId": "role-super", "assignedTo": user["id"]})
    return user


def add_grant(
    t: Tenant, user_email: str, scopes: list[str], *, display: str | None = None, client_id: str | None = None,
    anonymous: bool = False,
) -> dict[str, Any]:
    tok = t.tok
    grant: dict[str, Any] = {
        "userKey": user_email,
        "clientId": client_id or tok.slot(f"{t.rng.randint(10**9, 10**10 - 1)}-{tok.tag()}.apps.googleusercontent.com", "system", "oauthGrants.clientId"),
        "scopes": sorted(scopes),
    }
    if anonymous:
        grant["anonymous"] = True
    else:
        grant["displayText"] = display or tok.slot(f"{t.rng.choice(_WORDS)} Sync {tok.tag()}", "free", "oauthGrants.displayText")
    t.grants.append(grant)
    return grant


def add_mailbox(t: Tenant, email: str, *, forward_filter: dict[str, Any] | None = None) -> dict[str, Any]:
    box: dict[str, Any] = {
        "userEmail": email, "imap": {"enabled": False}, "pop": {"accessWindow": "disabled"},
        "vacation": {"enableAutoReply": False, "restrictToContacts": False, "restrictToDomain": False},
        "autoForwarding": {"enabled": False}, "filters": [], "forwardingAddresses": [],
        "sendAs": [{"sendAsEmail": email, "verificationStatus": "accepted", "isPrimary": True}], "delegates": [],
    }
    if forward_filter is not None:
        box["filters"].append(forward_filter)
    t.mailboxes.append(box)
    return box


def label_filter(t: Tenant, sender: str) -> dict[str, Any]:
    """A benign filter: labels mail from one sender and forwards nothing."""
    return {
        "id": t.tok.slot(f"filter-{t.tok.tag()}", "system", "mailboxSettings.filters.id"),
        "criteria": {"from": sender}, "action": {"addLabelIds": ["Label_1"]},
    }


def _breach_section(t: Tenant, events: list[dict[str, Any]]) -> dict[str, Any]:
    """The ``google_breach_events.breachEvents`` section the collector writes: rows, the shared explicit bounds and
    one outcome per pinned stream over those bounds (a replay needs the removal stream's own outcome)."""
    start, end = iso(days_before(t.as_of, t.breach_span_days)), iso(t.as_of)
    streams = [{"event": name, "status": "ok", "collection_truncated": False, "window_start": start, "window_end": end}
               for name in BREACH_EVENTS]
    return {"window_start": start, "window_end": end, "value": events, "streams": streams}


def breach_event(
    t: Tenant, name: str, when: datetime, parameters: list[dict[str, Any]], *, actor: str | None = None,
) -> dict[str, Any]:
    """One raw Reports API admin activity row holding one event of the pinned breach stream."""
    row = {
        "id": {
            "time": iso(when), "applicationName": "admin", "customerId": t.customer,
            "uniqueQualifier": t.tok.slot(f"ev-{t.tok.tag()}", "system", "breachEvents.id"),
        },
        "actor": {"email": actor or t.super_admins()[0]["primaryEmail"]},
        "events": [{"name": name, "parameters": parameters}],
    }
    t.breach_events.append(row)
    return row


def authorize_event(t: Tenant, client_id: str, scopes: list[str], when: datetime) -> dict[str, Any]:
    return breach_event(t, EVENT_AUTHORIZE, when, [
        {"name": "API_CLIENT_NAME", "value": client_id}, {"name": "API_SCOPES", "multiValue": sorted(scopes)},
    ])


def remove_event(t: Tenant, client_id: str, when: datetime) -> dict[str, Any]:
    return breach_event(t, EVENT_REMOVE, when, [{"name": "API_CLIENT_NAME", "value": client_id}])


def admin_privilege_event(t: Tenant, user_email: str, when: datetime) -> dict[str, Any]:
    """The event that makes ``user_email`` a super admin: GRANT_ADMIN_PRIVILEGE or ASSIGN_ROLE of the seed admin role."""
    if t.rng.random() < 0.5:
        return breach_event(t, EVENT_GRANT_ADMIN, when, [{"name": "USER_EMAIL", "value": user_email}])
    return breach_event(t, EVENT_ASSIGN_ROLE, when, [
        {"name": "ROLE_NAME", "value": SUPER_ADMIN_ROLE_NAME}, {"name": "USER_EMAIL", "value": user_email},
    ])


def _build_base(t: Tenant, user_count: int) -> None:
    rng, tok = t.rng, t.tok
    for _ in range(rng.randint(1, 4)):
        name = tok.slot(f"{rng.choice(_DEPTS)} {tok.tag()}", "identifier", "orgUnits.name")
        parent = rng.choice(t.ous) if t.ous and rng.random() < 0.3 else None
        t.ous.append({
            "orgUnitId": f"id:{tok.slot(f'ou{tok.tag()}', 'system', 'orgUnits.orgUnitId')}", "name": name,
            "orgUnitPath": (parent["orgUnitPath"] if parent else "") + "/" + name,
            "parentOrgUnitPath": parent["orgUnitPath"] if parent else "/",
            "parentOrgUnitId": parent["orgUnitId"] if parent else "id:root-ou",
        })
    t.roles.append({"roleId": "role-super", "roleName": "Super Admin", "isSuperAdminRole": True})
    add_user(t, admin=True)
    add_user(t, admin=True)  # a second long-standing super admin, so a lone new one is never "the" admin
    for _ in range(user_count - 2):
        add_user(t)
    delegated = tok.slot(f"role-{tok.tag()}", "system", "roles.roleId")
    t.roles.append({"roleId": delegated, "roleName": tok.slot(f"{rng.choice(_WORDS)} admins {tok.tag()}", "free", "roles.roleName"), "isSuperAdminRole": False})
    helpdesk = rng.choice(t.regular_users())
    helpdesk["isDelegatedAdmin"] = True
    t.assignments.append({"roleId": delegated, "assignedTo": helpdesk["id"]})

    for _ in range(rng.randint(1, 4)):
        email = f"{tok.slot(f'{rng.choice(_DEPTS).lower()}-{tok.tag()}', 'identifier', 'groups.email')}@{t.domain}"
        t.groups.append({"id": tok.slot(f"g-{tok.tag()}", "system", "groups.id"), "email": email,
                         "name": tok.slot(f"{rng.choice(_DEPTS)} list {tok.tag()}", "free", "groups.name"),
                         "whoCanJoin": rng.choice(GROUP_ENUMS["whoCanJoin"])})
        for member in rng.sample(t.emails, min(len(t.emails), rng.randint(1, 3))):
            t.members.append({"groupEmail": email, "id": tok.slot(f"m-{tok.tag()}", "system", "groupMembers.id"),
                              "email": member, "role": rng.choice(("MEMBER", "OWNER", "MANAGER")), "type": "USER"})
        t.group_settings.append({"email": email, **{key: rng.choice(values) for key, values in GROUP_ENUMS.items()}, "allowExternalMembers": "false"})

    for _ in range(rng.randint(0, 3)):
        add_grant(t, rng.choice(t.emails), rng.sample(BENIGN_SCOPES, rng.randint(1, 3)))
    for email in rng.sample(t.emails, rng.randint(1, min(4, len(t.emails)))):
        add_mailbox(t, email, forward_filter=label_filter(t, rng.choice(t.emails)) if rng.random() < 0.4 else None)

    for _ in range(rng.randint(0, 4)):
        t.logins.append({"id": {"uniqueQualifier": tok.slot(f"login-{tok.tag()}", "system", "loginActivities.id"), "time": iso(days_before(t.as_of, rng.uniform(0.1, 20), rng))},
                         "actor": {"email": rng.choice(t.emails)}, "events": [{"name": rng.choice(_LOGIN_EVENTS)}]})
    for _ in range(rng.randint(0, 3)):
        t.admin_acts.append({"id": {"uniqueQualifier": tok.slot(f"act-{tok.tag()}", "system", "adminActivities.id"), "time": iso(days_before(t.as_of, rng.uniform(1, 90), rng))},
                             "actor": {"email": t.super_admins()[0]["primaryEmail"]}, "events": [{"name": rng.choice(_BENIGN_ADMIN_EVENTS)}]})

    t.sso.append({"targetOrgUnit": "orgUnits/root-ou", "ssoMode": rng.choice(("SSO_OFF", "SAML_SSO"))})
    for _ in range(rng.randint(0, 3)):
        t.mobiles.append({
            "resourceId": tok.slot(f"mobile-{tok.tag()}", "system", "mobileDevices.resourceId"), "email": [rng.choice(t.emails)],
            "model": tok.slot(f"{rng.choice(('Pixel', 'iPhone', 'Galaxy'))} {tok.tag()}", "free", "mobileDevices.model"),
            "os": rng.choice(("iOS", "Android")), "status": "APPROVED", "deviceCompromisedStatus": "No compromise detected",
            "encryptionStatus": "Encrypted", "devicePasswordStatus": "On", "lastSync": user_time(days_before(t.as_of, rng.uniform(0.1, 20), rng)),
        })


def render(t: Tenant) -> dict[str, Any]:
    """The raw replay sample: collector name to section to payload, in the shape of ``examples/google_workspace_sample.json``."""
    domains = [{"domainName": t.domain, "verified": True, "isPrimary": True}]
    root = {"query": "entity.org_units.exists(org_unit, org_unit.org_unit_id == orgUnitId('root-ou'))", "orgUnit": "orgUnits/root-ou", "sortOrder": 1}
    two_step = [
        {"name": "policies/two-step-enforcement-root", "customer": f"customers/{t.customer}", "policyQuery": root, "type": "ADMIN",
         "setting": {"type": "settings/security.two_step_verification_enforcement", "value": {"enforcedFrom": iso(days_before(t.as_of, 900))}}},
        {"name": "policies/two-step-enrollment-root", "customer": f"customers/{t.customer}", "policyQuery": root, "type": "SYSTEM",
         "setting": {"type": "settings/security.two_step_verification_enrollment", "value": {"allowEnrollment": True}}},
    ]
    events = sorted(t.breach_events, key=lambda e: (e["id"]["time"], e["id"]["uniqueQualifier"]))
    sample: dict[str, Any] = {
        "_fixture_provenance": {
            "fixture_id": f"synth-gws-{t.slug}", "fixture_version": "1", "provider": "google_workspace", "seed_kind": "synthetic",
            "synthetic": True, "description": "Synthetic tenant from scripts/synth_tenants. Every name, domain and identifier is fictional.",
        },
        "google_directory": {
            "users": {"value": t.users}, "groups": {"value": t.groups}, "domains": {"value": domains}, "roles": {"value": t.roles},
            "roleAssignments": {"value": t.assignments}, "groupMembers": {"value": t.members}, "oauthGrants": {"value": t.grants},
            "oauthGrantsErrors": {"value": t.grant_errors},
            "orgUnits": {"value": t.ous},
        },
        "google_gmail_settings": {"mailboxSettings": {"value": t.mailboxes}},
        "google_reports": {"loginActivities": {"value": t.logins}, "adminActivities": {"value": t.admin_acts}},
        "google_alert_center": {"alerts": {"value": []}},
        "google_policies": {"twoStepVerificationPolicies": {"value": two_step}, "policySettings": {"value": two_step}},
        "google_setting_events": {"settingEvents": {"window_start": iso(days_before(t.as_of, RETENTION_DAYS)), "window_end": iso(t.as_of), "value": []}},
        "google_breach_events": {"breachEvents": _breach_section(t, events)},
        "google_token_authorize_events": {"tokenAuthorizeEvents": {
            "window_start": iso(days_before(t.as_of, RETENTION_DAYS)), "window_end": iso(t.as_of),
            "value": t.token_authorisations,
            **({"collection_truncated": True, "truncation_reason": "operator_limit"} if t.token_authorisations_capped else {}),
        }},
        "google_sso_assignments": {"inboundSsoAssignments": {"value": t.sso}},
        "google_devices": {"mobileDevices": {"value": t.mobiles}, "chromeosDevices": {"value": []}},
        "google_groups_settings": {"groupSettings": {"value": t.group_settings}},
    }
    if t.single_mailbox:
        # Under an OAuth sign-in without delegation only the signed-in mailbox is read, and delegates are skipped.
        row = t.mailboxes[0]
        row["skippedSettings"] = ["delegates"]
        row["delegates_error"] = {"error_class": "subject_scope", "error": "Gmail delegates can be listed only under domain-wide delegation; they were not read."}
        sample["google_gmail_settings"]["mailboxSettings"]["value"] = [row]
    for collector, section in t.blocked_sections:
        sample[collector][section] = {"error": "Forbidden", "error_class": "insufficient_permissions"}
    for collector, section in t.dropped_sections:
        sample[collector].pop(section, None)
    for collector in t.dropped_collectors:
        sample.pop(collector, None)
    return sample


def signal_ids() -> tuple[str, ...]:
    return ALL_SIGNALS


def trap_names() -> tuple[str, ...]:
    from .traps_gws import TRAPS

    return tuple(sorted(TRAPS))


def build_tenant(spec: Spec, index: int) -> tuple[str, dict[str, Any]]:
    """One tenant: its directory name and its files (``sample.json``, ``labels.json``, ``meta.json``)."""
    from .plants_gws import BREACH_RULE_IDS, MAPPED_RULE_IDS, PLANTS, apply_gap
    from .traps_gws import TRAPS

    rng = tenant_rng(f"auditex-gws:{spec.seed}", index)
    slug = f"t{index:05d}"
    org = rng.choice(_ORGS)
    t = Tenant(
        index=index, rng=rng, tok=Tokens(rng), as_of=as_of_instant(spec.as_of), slug=slug, domain=f"{org}-{slug}.example",
        customer=f"C0{index:07d}", other=rng.choice(("partner.example", "other.example", "consult.example")),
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
    text = repr(sample)
    labels = {**t.labels.as_dict(), "breach_rule_ids": list(BREACH_RULE_IDS), "mapped_rule_ids": list(MAPPED_RULE_IDS)}
    meta = {
        "as_of": spec.as_of, "customer_id": t.customer, "domain": t.domain, "generator": "synth_tenants", "index": index,
        "provider": "gws", "seed": spec.seed, "slots": [s for s in t.tok.slots if s["token"] in text],
        "user_count": len(t.users), "variant": variant.text,
    }
    return slug, {"sample.json": sample, "labels.json": labels, "meta.json": meta}


def generate(spec: Spec) -> list[tuple[str, dict[str, Any]]]:
    if spec.provider != "gws":
        raise ValueError("this generator builds gws corpora; the m365 generator is a separate module")
    return [build_tenant(spec, index) for index in range(spec.count)]
