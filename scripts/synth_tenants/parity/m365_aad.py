"""Microsoft 365 Entra ID (AAD) sections of the parity tenant model, and the two views rendered from them (plan D2, D4).

The model holds each section in the ScubaGear ``ProviderSettingsExport`` shape, which is also the shape the value-rule
vectors use. Two pure functions render it:

* ``export_fragment`` is the AAD part of a ScubaGear provider export (lane A input, lane B export path).
* ``sample_fragment`` is the AAD part of an offline replay sample, in the Graph shapes the collectors write; the
  projection turns it back into the same sections (lane B sample path). It reverses the adapters in
  ``auditex.scuba_projection`` and ``auditex.scuba_adapters_aad``.

A section value a view cannot write faithfully (a boundary draw, a vector row with anonymised ids) is still written as
close as it can be; when the adapters then read something else, lane B reports it. The assembler that wraps these
fragments in a whole tenant (tenant id, scuba_config, the other providers' sections) is the sweep's, not this module's.
Local files only; nothing here reads a tenant or the network.
"""
from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from ..core import days_before, new_guid
from .m365_exo import conform
from .model import REGISTRY, BuildContext
from .mutators import MISSING

PROVIDER = "m365"
SECTIONS = (
    "conditional_access_policies", "authorization_policies", "authentication_method", "directory_settings",
    "domain_settings", "default_app_management_policy", "app_management_policies",
    "risky_delegated_permission_classifications", "privileged_users", "privileged_roles", "service_plans",
)
LEDGER = ("aad_successful_commands", "aad_unsuccessful_commands")
RISKY_PERMISSIONS = Path(__file__).resolve().parents[3] / "configs" / "risky-delegated-permissions.json"

# Built-in role template ids (Microsoft's published ones); only the names must read as privileged.
ROLE_IDS = {
    "Global Administrator": "62e90394-69f5-4237-9190-012177145e10",
    "Privileged Role Administrator": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "Privileged Authentication Administrator": "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
    "Exchange Administrator": "29232cdf-9323-42fd-ade2-1d097af3e4de",
    "SharePoint Administrator": "f28a1f50-f6e7-4571-818b-6a12f2af6b6c",
    "Security Administrator": "194ae4cb-b126-40b2-bd5b-6091b380977d",
    "Helpdesk Administrator": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
    "Application Administrator": "9b895d92-d3e6-4086-a3d3-b2e3a9bdfa5b",
    "Conditional Access Administrator": "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # gitleaks:allow (a published role template id)
}
_ADMIN_ROLES = tuple(ROLE_IDS)
_FIRST = ("Amelia", "Bram", "Chiara", "Declan", "Elodie", "Farid", "Greta", "Hugo", "Isla", "Jonas", "Kira", "Leon")
_LAST = ("Ashby", "Brennan", "Castell", "Dunmore", "Everard", "Fairley", "Garrick", "Holloway", "Ingram", "Jessop")
_PLANS = (("AAD_PREMIUM_P2", "eec0eb4f-6444-4f95-aba0-50c24d67f998"), ("AAD_PREMIUM", "41781fb2-bc02-4b7c-bd55-b576c07bb09d"),
          ("AAD_PREMIUM_P1", "c7d91867-e1ce-4402-8d4f-22188b44b6c2"), ("MFA_PREMIUM", "8a256a2b-b617-496d-b51b-e76466e88db0"),
          ("EXCHANGE_S_ENTERPRISE", "efb87545-963c-4e0d-99df-69c6916d9eb0"))
_DATE = re.compile(r"/Date\((-?\d+)\)/")
# The guest role templates Entra ID offers (restricted, limited, same as members); a random GUID is none of them.
GUEST_ROLES = ("2af84b1e-32c8-42b7-82bc-daa82404023b", "10dae51f-b6af-4016-8d66-8c2a99b929b3",
               "a0b1b346-4d3e-4e8b-98f8-753987be4970")
# Every rule id ``/policies/roleManagementPolicies/{id}/rules`` returns; ScubaGear's exporter stores them all
# (ExportAADProvider.psm1 at 2446ad723b7f, no filter in ScubaGearApiCatalog.json).
GRAPH_RULE_IDS = frozenset({
    "Expiration_Admin_Eligibility", "Expiration_Admin_Assignment", "Expiration_EndUser_Assignment",
    "Enablement_Admin_Eligibility", "Enablement_Admin_Assignment", "Enablement_EndUser_Assignment",
    "Notification_Admin_Admin_Eligibility", "Notification_Requestor_Admin_Eligibility",
    "Notification_Approver_Admin_Eligibility", "Notification_Admin_Admin_Assignment",
    "Notification_Requestor_Admin_Assignment", "Notification_Approver_Admin_Assignment",
    "Notification_Admin_EndUser_Assignment", "Notification_Requestor_EndUser_Assignment",
    "Notification_Approver_EndUser_Assignment", "Approval_EndUser_Assignment", "AuthenticationContext_EndUser_Assignment",
})
FULL_RULES_SHARE = 0.1  # tenants whose role rules also hold the enablement and authentication-context rules
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _dotnet_date(moment: datetime) -> str:
    return f"/Date({int((moment - _EPOCH).total_seconds()) * 1000})/"


def _iso_from_dotnet(value: Any) -> Any:
    """The ISO instant of a ``/Date(ms)/`` string; anything else is returned unchanged."""
    match = _DATE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return value
    return (_EPOCH + timedelta(milliseconds=int(match[1]))).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lower_first(value: Any, drop: frozenset[str] = frozenset()) -> Any:
    """Graph writes camelCase where ScubaGear's export writes PascalCase."""
    if isinstance(value, dict):
        return {(k[:1].lower() + k[1:] if isinstance(k, str) else k): _lower_first(v, drop) for k, v in value.items()
                if k not in drop}
    if isinstance(value, list):
        return [_lower_first(v, drop) for v in value]
    return value


# ----------------------------------------------------------------------------------------------------------------------
# Defaults: a plausible tenant, every value in a shape the pinned rules and the shape gate know.

def _ca(name: str, users: dict[str, Any], grant: dict[str, Any], *, apps: list[str] | None = None,
        client_types: list[str] | None = None, sign_in_risk: list[str] | None = None,
        user_risk: list[str] | None = None, state: str = "enabled", agent_risk: str | None = None,
        agents: list[str] | None = None) -> dict[str, Any]:
    return {
        "Conditions": {
            # Graph (and so ScubaGear's export) writes the agent identity conditions on every policy, null when unset.
            "AgentIdRiskLevels": agent_risk,
            "ClientApplications": {"IncludeAgentIdServicePrincipals": agents} if agents else None,
            "Applications": {"ExcludeApplications": [], "IncludeApplications": apps or ["All"], "IncludeUserActions": []},
            "AuthenticationFlows": {"TransferMethods": None},
            "ClientAppTypes": client_types or ["all"],
            "SignInRiskLevels": sign_in_risk or [], "UserRiskLevels": user_risk or [],
            "Users": {"ExcludeGroups": [], "ExcludeGuestsOrExternalUsers": None, "ExcludeRoles": [], "ExcludeUsers": [],
                      "IncludeRoles": [], "IncludeUsers": [], **users},
        },
        "DisplayName": name, "GrantControls": {"AuthenticationStrength": None, **grant}, "State": state,
    }


def default_conditional_access(admin_roles: list[str], *, agents: bool = False) -> list[dict[str, Any]]:
    role_ids = [ROLE_IDS[r] for r in admin_roles if r in ROLE_IDS] or [ROLE_IDS["Global Administrator"]]
    extra = [_ca("Block high-risk agents", {"IncludeUsers": ["All"]}, {"BuiltInControls": ["block"]},
                 agent_risk="high", agents=["All"])] if agents else []
    return extra + [
        _ca("Block legacy authentication", {"IncludeUsers": ["All"]}, {"BuiltInControls": ["block"]},
            client_types=["other", "exchangeActiveSync"]),
        _ca("Require MFA for all users", {"IncludeUsers": ["All"]}, {"BuiltInControls": ["mfa"]}),
        _ca("Require MFA for administrators", {"IncludeRoles": role_ids}, {"BuiltInControls": ["mfa"]}),
        _ca("Block high-risk sign-ins", {"IncludeUsers": ["All"]}, {"BuiltInControls": ["block"]}, sign_in_risk=["high"]),
        _ca("Block high-risk users", {"IncludeUsers": ["All"]}, {"BuiltInControls": ["block"]}, user_risk=["high"]),
    ]


def default_authorization(guid: str, guest_role: str) -> list[dict[str, Any]]:
    return [{
        "AllowInvitesFrom": "adminsAndGuestInviters",
        "DefaultUserRolePermissions": {"AllowedToCreateApps": False},
        "GuestUserRoleId": guest_role, "Id": guid,
        "PermissionGrantPolicyIdsAssignedToDefaultUserRole": ["ManagePermissionGrantsForSelf.microsoft-user-default-low"],
    }]


def default_authentication_method() -> list[dict[str, Any]]:
    block = {"State": "enabled", "IncludeTarget": {"Id": "all_users"}, "ExcludeTarget": {"Id": "00000000-0000-0000-0000-000000000000"}}
    return [{
        "authentication_method_policy": {"PolicyMigrationState": "migrationComplete"},
        "authentication_method_feature_settings": [
            {"Id": "MicrosoftAuthenticator", "State": "enabled", "IsSoftwareOathEnabled": False,
             "FeatureSettings": {"DisplayAppInformationRequiredState": dict(block),
                                 "DisplayLocationInformationRequiredState": dict(block)}},
            {"Id": "Sms", "State": "disabled"}, {"Id": "Voice", "State": "disabled"}, {"Id": "Email", "State": "disabled"},
        ],
    }]


def default_directory_settings(guid: str) -> list[dict[str, Any]]:
    return [{"DisplayName": "Consent Policy Settings", "Id": guid, "TemplateId": "dffd5d46-495d-40a9-8e21-954ff55e198a",
             "Values": [{"Name": "EnableAdminConsentRequests", "Value": "true"}]}]


def default_domains(domains: list[str]) -> list[dict[str, Any]]:
    return [{"AuthenticationType": "Managed", "Id": name, "IsDefault": i == 0, "IsInitial": i == 1, "IsRoot": True,
             "IsVerified": True, "PasswordNotificationWindowInDays": 14, "PasswordValidityPeriodInDays": 2147483647,
             "SupportedServices": ["Email"]} for i, name in enumerate(domains)]


def _restrictions(kind: str, moment: str, lifetime: str = "P365D") -> list[dict[str, Any]]:
    kinds = {"PasswordCredentials": ("symmetricKeyAddition", "customPasswordAddition", "passwordAddition"),
             "KeyCredentials": ("trustedCertificateAuthority", "asymmetricKeyLifetime")}[kind]
    return [{"MaxLifetime": lifetime if t == "asymmetricKeyLifetime" else None,
             "RestrictForAppsCreatedAfterDateTime": moment, "RestrictionType": t, "State": "enabled"} for t in kinds]


def default_app_management_policy(guid: str, lifetime: str = "P365D") -> list[dict[str, Any]]:
    moment = "/Date(-62135596800000)/"
    scope = {"KeyCredentials": _restrictions("KeyCredentials", moment, lifetime),
             "PasswordCredentials": _restrictions("PasswordCredentials", moment)}
    return [{"ApplicationRestrictions": copy.deepcopy(scope), "DisplayName": "Default app management tenant policy",
             "Id": guid, "IsEnabled": True, "ServicePrincipalRestrictions": copy.deepcopy(scope)}]


def _rules(role: str, expire_days: int, *, full: bool = False) -> list[dict[str, Any]]:
    base = {"RuleSource": role, "RuleSourceType": "Directory Role"}
    extra = [
        {"Id": "Enablement_Admin_Eligibility", "EnabledRules": [], **base},
        {"Id": "Enablement_Admin_Assignment", "EnabledRules": ["Justification"], **base},
        {"Id": "Enablement_EndUser_Assignment", "EnabledRules": ["MultiFactorAuthentication", "Justification"], **base},
        {"Id": "AuthenticationContext_EndUser_Assignment", "IsEnabled": False, "ClaimValue": None, **base},
    ] if full else []
    return extra + [
        {"Id": "Expiration_Admin_Assignment", "IsExpirationRequired": False, "MaximumDuration": f"P{expire_days}D", **base},
        {"Id": "Expiration_EndUser_Assignment", "IsExpirationRequired": True, "MaximumDuration": "PT8H", **base},
        {"Id": "Expiration_Admin_Eligibility", "IsExpirationRequired": True, "MaximumDuration": "P365D", **base},
        {"Id": "Notification_Admin_Admin_Eligibility", "NotificationRecipients": [], "NotificationType": "Email", **base},
        {"Id": "Notification_Admin_EndUser_Assignment", "NotificationRecipients": [], "NotificationType": "Email", **base},
        {"Id": "Notification_Admin_Admin_Assignment", "NotificationRecipients": [], "NotificationType": "Email", **base},
        {"Id": "Notification_Requestor_Admin_Assignment", "NotificationRecipients": [], "NotificationType": "Email", **base},
        {"Id": "Notification_Approver_Admin_Assignment", "NotificationRecipients": [], "NotificationType": "Email", **base},
        {"Id": "Approval_EndUser_Assignment", "Setting": {"IsApprovalRequired": False}, **base},
    ]


# ----------------------------------------------------------------------------------------------------------------------
# Builders. Order 0 and 1 make the administrators and their roles; the rest read them through ``ctx.shared``.

def _tenant_facts(ctx: BuildContext) -> dict[str, Any]:
    """Names shared by several sections, drawn once on first use from the section's own stream."""
    facts = ctx.shared.setdefault("aad", {})
    if "domains" not in facts:
        facts["domains"] = [f"t{ctx.rng.getrandbits(24):06x}.example", f"t{ctx.rng.getrandbits(24):06x}.onmicrosoft.example"]
    return facts


def _draw(ctx: BuildContext, rows: list[Any]) -> Any:
    """Draw every row of a list section on its own path (``[]...``, the key the vector pools use).

    The section as a whole is drawn only rarely: the pools hold the vectors' whole-section oddities (a bare string, a
    null) at the root, and drawing them at the full mix would leave most tenants with an unusable section.
    """
    value = [ctx.drawer.fill(ctx.section, row, "[]") for row in rows]
    if ctx.drawer.mix.boundary == 0:  # a clean section: pooled values in the shapes Graph and ScubaGear return
        return [_conform_row(ctx.section, d, v) for d, v in zip(rows, value, strict=True)]
    value = [row for row in value if row is not MISSING]
    if ctx.drawer.mix.boundary > 0 and ctx.rng.random() < 0.05:
        return ctx.pick("", value, container=True)
    return value


def _graph_rule(rule: Any) -> bool:
    """Whether a rule row is one Graph returns: a known id with the fields its kind always carries."""
    if not (isinstance(rule, dict) and rule.get("Id") in GRAPH_RULE_IDS):
        return False
    kind = rule["Id"].split("_", 1)[0]
    if kind == "Expiration":
        return isinstance(rule.get("IsExpirationRequired"), bool) and isinstance(rule.get("MaximumDuration"), str) \
            and bool(rule["MaximumDuration"])
    if kind == "Notification":
        recipients = rule.get("NotificationRecipients")
        return (isinstance(recipients, list) and all(isinstance(r, str) for r in recipients)
                and (rule.get("NotificationType") is None or isinstance(rule.get("NotificationType"), str)))
    if kind == "Approval":
        setting = rule.get("Setting")
        return isinstance(setting, dict) and isinstance(setting.get("IsApprovalRequired"), bool)
    return True


def _conform_rules(rules: Any, default: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A clean section's rules: rows Graph can return (``_graph_rule``, each id once), a pooled row Graph cannot
    return swapped for the default row of its id; none left is the default set. The pools hold the vectors' Rego
    unit-test rows (invented ids such as "Other_Rule", kinds missing their fields): boundary shapes."""
    if not isinstance(rules, list):
        return copy.deepcopy(default)
    by_id = {rule["Id"]: rule for rule in default}
    kept, seen = [], set()
    for rule in rules:
        if not _graph_rule(rule):
            rule = by_id.get(rule.get("Id")) if isinstance(rule, dict) else None
        if rule is not None and rule["Id"] not in seen:
            seen.add(rule["Id"])
            kept.append(copy.deepcopy(rule))
    return kept or copy.deepcopy(default)


def _graph_date(value: Any) -> bool:
    return value is None or isinstance(value, str) and _DATE.fullmatch(value) is not None


CA_STATES = ("enabled", "disabled", "enabledForReportingButNotEnforced")
INVITES = ("none", "adminsAndGuestInviters", "adminsGuestInvitersAndAllMembers", "everyone")


def _conform_row(section: str, default: Any, drawn: Any) -> Any:
    """One row of a clean section: ``conform`` (the default's keys and JSON types), plus the enumerations Graph keeps
    to its own values. A conditional access policy keeps a pooled authentication strength in a shape Graph returns."""
    out = conform(default, drawn)
    if section == "conditional_access_policies" and isinstance(out, dict) and out.get("State") not in CA_STATES:
        out["State"] = default["State"]  # Graph's three states; the vectors' others are boundary shapes
    if section == "conditional_access_policies" and isinstance(drawn, dict):
        strength = (drawn.get("GrantControls") or {}).get("AuthenticationStrength") if isinstance(
            drawn.get("GrantControls"), dict) else None
        combos = strength.get("AllowedCombinations") if isinstance(strength, dict) else None
        if isinstance(combos, list) and combos and all(isinstance(c, str) for c in combos):
            out["GrantControls"]["AuthenticationStrength"] = copy.deepcopy(strength)
    if section == "authorization_policies" and isinstance(out, dict):
        if out.get("GuestUserRoleId") not in GUEST_ROLES:
            out["GuestUserRoleId"] = default["GuestUserRoleId"]
        if out.get("AllowInvitesFrom") not in INVITES:
            out["AllowInvitesFrom"] = default["AllowInvitesFrom"]
    return out


def _build_privileged_users(ctx: BuildContext) -> Any:
    facts = _tenant_facts(ctx)
    users: dict[str, Any] = {}
    held: dict[str, list[str]] = {}
    for number in range(1, ctx.rng.randint(1, min(6, max(2, ctx.users // 3))) + 1):
        guid = new_guid(ctx.rng)
        roles = ctx.rng.sample(_ADMIN_ROLES, ctx.rng.randint(1, 2))
        if ctx.rng.random() < 0.7 and "Global Administrator" not in roles:
            roles.insert(0, "Global Administrator")
        name = f"{ctx.rng.choice(_FIRST)} {ctx.rng.choice(_LAST)}"
        immutable = ctx.rng.choice([None, None, f"IMM-{ctx.rng.getrandbits(32):08x}"])
        entry = {
            "DisplayName": ctx.pick(f"User{number}.DisplayName", name),
            "OnPremisesImmutableId": ctx.pick(f"User{number}.OnPremisesImmutableId", immutable),
            "id": guid,
            "roles": ctx.pick(f"User{number}.roles", roles, container=True),
        }
        if ctx.drawer.mix.boundary == 0:
            # ScubaGear writes every key of a user (a null when Graph has none) and Graph names are text.
            if not (isinstance(entry["DisplayName"], str) and entry["DisplayName"].strip()):
                entry["DisplayName"] = name
            if not (entry["OnPremisesImmutableId"] is None or isinstance(entry["OnPremisesImmutableId"], str)):
                entry["OnPremisesImmutableId"] = immutable
            drawn = entry["roles"]
            if not (isinstance(drawn, list) and drawn and all(isinstance(r, str) and r in ROLE_IDS for r in drawn)):
                entry["roles"] = roles
        users[guid] = {k: v for k, v in entry.items() if v is not MISSING}
        held[guid] = [r for r in (users[guid].get("roles") or []) if isinstance(r, str)]
    facts["admins"] = held
    ctx.shared["aad_roles_used"] = sorted({r for roles in held.values() for r in roles})
    return users


def _build_privileged_roles(ctx: BuildContext) -> Any:
    facts = _tenant_facts(ctx)
    admins: dict[str, list[str]] = facts.get("admins", {})
    names = sorted({r for roles in admins.values() for r in roles} | set(ctx.rng.sample(_ADMIN_ROLES, 2)))
    full = ctx.rng.random() < FULL_RULES_SHARE
    rows = []
    for name in names:
        holders = sorted(g for g, roles in admins.items() if name in roles)
        assignments = []
        for guid in holders:
            start = _dotnet_date(days_before(ctx.as_of, ctx.rng.randint(30, 700)))
            end = ctx.rng.choice([None, None, _dotnet_date(days_before(ctx.as_of, -ctx.rng.randint(30, 400)))])
            assignments.append({"EndDateTime": end, "PrincipalId": guid, "StartDateTime": start})
        rows.append({"Assignments": assignments, "DisplayName": name,
                     "RoleTemplateId": ROLE_IDS.get(name) or new_guid(ctx.rng),
                     "Rules": _rules(name, ctx.rng.choice((15, 90, 180, 365)), full=full)})
    # A row ties the role, its policy and its holders together by id, so the row and its ids are never drawn; the
    # rules and the assignment dates are.
    clean = ctx.drawer.mix.boundary == 0
    for row in rows:
        default_rules = row["Rules"]
        default_assignments = copy.deepcopy(row["Assignments"])
        row["Rules"] = ctx.drawer.fill(ctx.section, row["Rules"], "[].Rules")
        row["Assignments"] = [
            {k: (v if k == "PrincipalId" else ctx.drawer.fill(ctx.section, v, f"[].Assignments[].{k}"))
             for k, v in a.items()} for a in row["Assignments"]]
        row["Assignments"] = [{k: v for k, v in a.items() if v is not MISSING} for a in row["Assignments"]]
        if clean:
            row["Rules"] = _conform_rules(row["Rules"], default_rules)
            row["Assignments"] = [a if set(a) == set(d) and all(_graph_date(a[k]) for k in ("StartDateTime", "EndDateTime"))
                                  else d for a, d in zip(row["Assignments"], default_assignments, strict=True)]
        if row["Rules"] is MISSING:
            del row["Rules"]
    if ctx.drawer.mix.boundary > 0 and ctx.rng.random() < 0.05:
        return ctx.pick("", rows, container=True)
    return rows


def _build_ca(ctx: BuildContext) -> Any:
    roles = ctx.shared.get("aad_roles_used") or ["Global Administrator"]
    return _draw(ctx, default_conditional_access(roles, agents=ctx.rng.random() < 0.4))


def _build_authorization(ctx: BuildContext) -> Any:
    guest = ctx.rng.choices(GUEST_ROLES, weights=(25, 60, 15))[0]  # limited is the tenant default
    return _draw(ctx, default_authorization(new_guid(ctx.rng), guest))


def _build_authentication_method(ctx: BuildContext) -> Any:
    return _draw(ctx, default_authentication_method())


def _build_directory_settings(ctx: BuildContext) -> Any:
    return _draw(ctx, default_directory_settings(new_guid(ctx.rng)))


def _build_domains(ctx: BuildContext) -> Any:
    return _draw(ctx, default_domains(_tenant_facts(ctx)["domains"]))


def _build_default_app_policy(ctx: BuildContext) -> Any:
    guid = new_guid(ctx.rng)
    return _draw(ctx, default_app_management_policy(guid, ctx.rng.choice(("P90D", "P180D", "P365D", "P365D", "P730D"))))


def _build_app_policies(ctx: BuildContext) -> Any:
    rows: list[dict[str, Any]] = []
    for _ in range(ctx.rng.choice((0, 0, 1, 2))):
        moment = "/Date(-62135596800000)/"
        target = [{"Id": new_guid(ctx.rng)}]
        scope = {kind: [{**entry, "AppliesTo": copy.deepcopy(target)} for entry in _restrictions(kind, moment)]
                 for kind in ("KeyCredentials", "PasswordCredentials")}
        rows.append({"AppliesTo": target, "DisplayName": "Custom app policy", "Id": new_guid(ctx.rng),
                     "IsEnabled": True, "Restrictions": scope})
    return _draw(ctx, rows)


def _risky_catalogue() -> dict[str, Any]:
    return json.loads(RISKY_PERMISSIONS.read_text(encoding="utf-8"))


def _build_risky(ctx: BuildContext) -> Any:
    rows: list[dict[str, Any]] = []
    catalogue = _risky_catalogue()
    resources = sorted(catalogue["resources"].items())
    if resources and ctx.rng.random() < 0.4:
        app_id, resource = ctx.rng.choice(resources)
        delegated = sorted(v["Name"] for v in catalogue["permissions"].get(resource, {}).get("Delegated", {}).values())
        if delegated:
            rows.append({"AppId": app_id, "DisplayName": resource, "ObjectId": new_guid(ctx.rng),
                         "RiskyPermClassifications": ctx.rng.sample(delegated, min(len(delegated), ctx.rng.randint(1, 3)))})
    return _draw(ctx, rows)


def _build_plans(ctx: BuildContext) -> Any:
    # Most tenants a SCuBA audit runs on hold Entra ID P2 (the PIM and risk policies need it); some do not.
    chosen = ctx.rng.sample(_PLANS[1:], ctx.rng.randint(0, 2))
    if ctx.rng.random() < 0.8 or not chosen:
        chosen.append(_PLANS[0])
    return _draw(ctx, [{"ServicePlanId": plan_id, "ServicePlanName": name} for name, plan_id in sorted(chosen)])


for _section, _builder, _order in (
    ("privileged_users", _build_privileged_users, 0), ("privileged_roles", _build_privileged_roles, 1),
    ("conditional_access_policies", _build_ca, 2), ("authorization_policies", _build_authorization, 3),
    ("authentication_method", _build_authentication_method, 3), ("directory_settings", _build_directory_settings, 3),
    ("domain_settings", _build_domains, 3), ("default_app_management_policy", _build_default_app_policy, 3),
    ("app_management_policies", _build_app_policies, 3),
    ("risky_delegated_permission_classifications", _build_risky, 3), ("service_plans", _build_plans, 3),
):
    REGISTRY.register(PROVIDER, _section, _builder, _order)


# ----------------------------------------------------------------------------------------------------------------------
# Views.

def export_fragment(sections: dict[str, Any]) -> dict[str, Any]:
    """The AAD keys of a ScubaGear provider export: each present section as is, and the command ledger."""
    out = {name: copy.deepcopy(sections[name]) for name in SECTIONS if name in sections}
    out.update({key: [] for key in LEDGER})
    return out


def _role_name_ids(sections: dict[str, Any]) -> dict[str, str]:
    """Role name to definition id for every role either section names; a row's own template id wins."""
    ids: dict[str, str] = {}
    roles = sections.get("privileged_roles")
    for row in roles if isinstance(roles, list) else []:
        if isinstance(row, dict) and isinstance(row.get("DisplayName"), str) and isinstance(row.get("RoleTemplateId"), str):
            ids.setdefault(row["DisplayName"], row["RoleTemplateId"])
    users = sections.get("privileged_users")
    for entry in users.values() if isinstance(users, dict) else []:
        for role in entry.get("roles") or [] if isinstance(entry, dict) else []:
            if isinstance(role, str):
                ids.setdefault(role, ROLE_IDS.get(role) or _stable_guid(role))
    return ids


def _stable_guid(text: str) -> str:
    import hashlib
    h = hashlib.sha256(text.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-8{h[17:20]}-{h[20:32]}"


def _rows(values: Any) -> dict[str, Any]:
    return {"value": values}


def _domains_part(sections: dict[str, Any]) -> dict[str, Any]:
    if "domain_settings" not in sections:
        return {}
    domains = sections["domain_settings"]
    _need_list(domains)
    _unique([d.get("Id") for d in domains if isinstance(d, dict)])
    return {"domains": _rows([_lower_first(d) for d in domains])}


def _directory_part(sections: dict[str, Any], tenant: str, names: dict[str, str]) -> dict[str, Any]:
    """Users, their role assignments and the role definitions: the effective administrator set is built from them."""
    out: dict[str, Any] = {}
    users = sections.get("privileged_users")
    if "privileged_users" in sections and not isinstance(users, dict):
        raise ValueError("user map required")
    if isinstance(users, dict):
        rows, assignments = [], []
        for number, (key, entry) in enumerate(sorted(users.items()), 1):
            if not isinstance(entry, dict):
                continue
            principal = entry.get("id") if isinstance(entry.get("id"), str) else key
            row = {"id": principal, "userPrincipalName": f"admin{number}@{tenant}.example", "userType": "Member",
                   "accountEnabled": True}
            if "DisplayName" in entry:
                row["displayName"] = entry["DisplayName"]
            if "OnPremisesImmutableId" in entry:
                row["onPremisesImmutableId"] = entry["OnPremisesImmutableId"]
            rows.append(row)
            held = entry.get("roles")
            if not (isinstance(held, list) and held and all(isinstance(r, str) and "administrator" in r.lower() for r in held)):
                # Graph lists a person here only for a role that reads as privileged; a user without one is no admin.
                raise ValueError("privileged roles required")
            for role in held:
                if isinstance(role, str):
                    assignments.append({"id": f"ra-{number}-{len(assignments)}", "principalId": principal,
                                        "roleDefinitionId": names[role], "directoryScopeId": "/"})
        _unique([r["id"] for r in rows])
        out["users"], out["roleAssignments"] = _rows(rows), _rows(assignments)
    out["roleDefinitions"] = _rows([{"id": rid, "templateId": rid, "displayName": name, "isBuiltIn": True, "description": name}
                                    for name, rid in sorted(names.items())])
    return out


def _governance_part(sections: dict[str, Any], tenant: str, names: dict[str, str]) -> dict[str, Any]:
    roles = sections.get("privileged_roles")
    _need_list(roles)
    instances, policy_assignments, rules = [], [], []
    rows = [r for r in roles if isinstance(r, dict)]
    _unique([str(r.get("RoleTemplateId") or names.get(r.get("DisplayName"), "")).lower() for r in rows])
    for number, row in enumerate(rows):
        role_id = row.get("RoleTemplateId") or names.get(row.get("DisplayName"), "")
        _unique([rule.get("Id") for rule in row.get("Rules") or []])
        policy = f"DirectoryRole_{tenant}_{role_id}"
        policy_assignments.append({"id": f"{policy}_{role_id}", "policyId": policy, "roleDefinitionId": role_id,
                                   "scopeId": "/", "scopeType": "DirectoryRole"})
        for index, assignment in enumerate(row.get("Assignments") or []):
            item = {"id": f"rasi-{number}-{index}", "roleDefinitionId": role_id, "directoryScopeId": "/",
                    "assignmentType": "Assigned", "memberType": "Direct"}
            for source, target in (("PrincipalId", "principalId"), ("StartDateTime", "startDateTime"), ("EndDateTime", "endDateTime")):
                if source in assignment:
                    item[target] = _iso_from_dotnet(assignment[source])
            instances.append(item)
        for rule in row.get("Rules") or []:
            graph = _lower_first(rule, frozenset({"Id", "RuleSource", "RuleSourceType"}))
            rules.append({"policyId": policy, "id": rule.get("Id"), "@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyRule",
                          **graph})
    fanout = {"fanout_scope": "directory_role_policies", "fanout_limit": 250, "input_record_count": len(roles),
              "input_complete": True, "input_collection_limited": False, "fanout_total": len(roles),
              "fanout_target_count": len(roles), "fanout_omitted_count": 0, "failed_operation_count": 0,
              "malformed_rule_count": 0, "collection_truncated": False, "fanout_complete": True}
    return {"roleAssignmentScheduleInstances": _rows(instances), "roleAssignmentSchedules": _rows([]),
            "roleEligibilitySchedules": _rows([]), "roleManagementPolicyAssignments": _rows(policy_assignments),
            "roleManagementPolicyRules": {"fanout": fanout, "collection_truncated": False, "value": rules}}


def _risky_rows(rows: Any) -> list[dict[str, Any]]:
    _need_list(rows)
    catalogue = _risky_catalogue()
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        delegated = catalogue["permissions"].get(catalogue["resources"].get(row.get("AppId"), ""), {}).get("Delegated", {})
        by_name = {v["Name"]: pid for pid, v in delegated.items()}
        if any(n not in by_name for n in row.get("RiskyPermClassifications") or []):
            raise ValueError("permission outside the risky catalogue")
        out.append({"appId": row.get("AppId"), "displayName": row.get("DisplayName"), "servicePrincipalId": row.get("ObjectId"),
                    "classifications": [{"permissionId": by_name.get(n, _stable_guid(str(n))), "permissionName": n,
                                         "classification": "low"} for n in row.get("RiskyPermClassifications") or []]})
    return out


def _method_rows(sections: dict[str, Any]) -> dict[str, Any]:
    rows = sections.get("authentication_method")
    if not (isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)):
        raise ValueError("one policy row required")
    row = rows[0]
    held = row.get("authentication_method_policy")
    if not isinstance(held, dict):
        raise ValueError("policy object required")
    policy = {"id": "authenticationMethodsPolicy"}
    if "PolicyMigrationState" in held:
        policy["policyMigrationState"] = held["PolicyMigrationState"]
    configs = row.get("authentication_method_feature_settings")
    _need_list(configs)
    _unique([c.get("Id") for c in configs if isinstance(c, dict)] if isinstance(configs, list) else [])
    return {"authenticationMethodsPolicy": _rows([policy]),
            "authenticationMethodConfigurations": _rows(_lower_first(configs))}


def _need_list(value: Any) -> None:
    if not isinstance(value, list):
        raise ValueError("list required")


def _unique(ids: list[Any]) -> None:
    """Graph never returns two rows with one id, and a bundle keys its records by it; two would not replay."""
    if len(set(map(json.dumps, ids))) != len(ids):
        raise ValueError("duplicate id")


_WRITE_ERRORS = (TypeError, AttributeError, KeyError, ValueError, IndexError)


def _role_conflicts(names_by_source: list[tuple[str, str]]) -> bool:
    """Whether one role name carries two ids, or one id two names: the replay's role definitions cannot say both."""
    by_name: dict[str, set[str]] = {}
    by_id: dict[str, set[str]] = {}
    for name, rid in names_by_source:
        by_name.setdefault(name, set()).add(rid.lower())
        by_id.setdefault(rid.lower(), set()).add(name)
    return any(len(v) > 1 for v in by_name.values()) or any(len(v) > 1 for v in by_id.values())


def _role_pairs(sections: dict[str, Any]) -> list[tuple[str, str]]:
    pairs = []
    roles = sections.get("privileged_roles")
    for row in roles if isinstance(roles, list) else []:
        if isinstance(row, dict) and isinstance(row.get("DisplayName"), str) and isinstance(row.get("RoleTemplateId"), str):
            pairs.append((row["DisplayName"], row["RoleTemplateId"]))
    return pairs


def render_sample(sections: dict[str, Any], *, tenant: str = "t00000") -> tuple[dict[str, dict[str, Any]], list[str]]:
    """The sample fragment and the sections it could not write: a section whose model value the Graph shapes cannot
    hold (a wrong type, a role named twice under different ids) is left out of the fragment and listed."""
    gaps: list[str] = []
    names = _role_name_ids(sections)
    out: dict[str, dict[str, Any]] = {}

    def part(sections_named: tuple[str, ...], write: Any) -> None:
        present = tuple(s for s in sections_named if s in sections)
        if not present:
            return
        try:
            write()
        except _WRITE_ERRORS:
            gaps.extend(present)

    if _role_conflicts([*_role_pairs(sections), *names.items()]):
        gaps.extend(s for s in ("privileged_roles", "privileged_users") if s in sections)
    else:
        def directory() -> None:
            out.setdefault("identity", {}).update(_directory_part(sections, tenant, names))

        part(("privileged_users", "privileged_roles"), directory)

        def governance() -> None:
            if "privileged_roles" in sections:
                out["identity_governance"] = _governance_part(sections, tenant, names)

        part(("privileged_roles",), governance)

    def domains() -> None:
        out.setdefault("identity", {}).update(_domains_part(sections))

    part(("domain_settings",), domains)

    def conditional() -> None:
        ca = sections["conditional_access_policies"]
        _need_list(ca)
        if isinstance(ca, list):
            out["conditional_access"] = {"conditionalAccessPolicies": _rows([
                {"id": new_id(tenant, "ca", i), **_lower_first(p)} if isinstance(p, dict) else p for i, p in enumerate(ca)])}

    part(("conditional_access_policies",), conditional)

    def authorization() -> None:
        authz = sections["authorization_policies"]
        _need_list(authz)
        if isinstance(authz, list):
            _unique([r.get("Id") for r in authz if isinstance(r, dict)])
            rows = []
            for row in authz:
                graph = _lower_first(row) if isinstance(row, dict) else row
                if isinstance(graph, dict) and "permissionGrantPolicyIdsAssignedToDefaultUserRole" in graph:
                    permissions = graph.setdefault("defaultUserRolePermissions", {})
                    if isinstance(permissions, dict):
                        permissions["permissionGrantPoliciesAssigned"] = graph.pop("permissionGrantPolicyIdsAssignedToDefaultUserRole")
                rows.append(graph)
            out["external_identity"] = {"authorizationPolicy": _rows(rows)}
            out.setdefault("consent_policy", {})["authorizationPolicy"] = _rows(copy.deepcopy(rows))

    part(("authorization_policies",), authorization)

    def methods() -> None:
        written = _method_rows(sections)
        if written:
            out["auth_methods"] = written

    part(("authentication_method",), methods)

    def directory_settings() -> None:
        _need_list(sections["directory_settings"])
        if isinstance(sections["directory_settings"], list):
            _unique([r.get("Id") for r in sections["directory_settings"] if isinstance(r, dict)])
            out.setdefault("consent_policy", {})["directorySettings"] = _rows(_lower_first(sections["directory_settings"]))

    part(("directory_settings",), directory_settings)

    def default_policy() -> None:
        default = sections["default_app_management_policy"]
        if not (isinstance(default, list) and len(default) == 1 and isinstance(default[0], dict)):
            raise ValueError("one policy object required")
        if isinstance(default, list) and len(default) == 1 and isinstance(default[0], dict):
            out.setdefault("consent_policy", {})["defaultAppManagementPolicy"] = _rows([_lower_first(default[0])])

    part(("default_app_management_policy",), default_policy)

    def custom_policies() -> None:
        custom = sections["app_management_policies"]
        _need_list(custom)
        if isinstance(custom, list):
            graph, fanout = [], []
            for row in custom:
                if not isinstance(row, dict):
                    continue
                graph.append(_lower_first({k: v for k, v in row.items() if k != "AppliesTo"}))
                fanout.append({"policyId": row.get("Id"), "appliesTo": _lower_first(row.get("AppliesTo") or []),
                               "appliesToTruncated": False})
            _unique([r.get("policyId") for r in fanout])
            consent = out.setdefault("consent_policy", {})
            consent["appManagementPolicies"] = _rows(graph)
            consent["appManagementPolicyAppliesTo"] = _rows(fanout)

    part(("app_management_policies",), custom_policies)

    def risky() -> None:
        out["app_consent"] = {"delegatedPermissionClassifications": _rows(_risky_rows(
            sections["risky_delegated_permission_classifications"]))}

    part(("risky_delegated_permission_classifications",), risky)

    def plans() -> None:
        listed = sections["service_plans"]
        _need_list(listed)
        if isinstance(listed, list):
            out["licensing"] = {"subscribedSkus": _rows([{
                "skuId": _stable_guid(tenant + "sku"), "skuPartNumber": "SPE_E5", "capabilityStatus": "Enabled",
                "appliesTo": "User", "servicePlans": [
                    {"servicePlanId": p.get("ServicePlanId"), "servicePlanName": p.get("ServicePlanName"),
                     "provisioningStatus": "Success", "appliesTo": "Company"} for p in listed if isinstance(p, dict)]}])}

    part(("service_plans",), plans)
    return out, sorted(set(gaps))


def sample_fragment(sections: dict[str, Any], *, tenant: str = "t00000") -> dict[str, dict[str, Any]]:
    """Collector name to operation to payload, for the AAD sections present, in the Graph shapes the replay reads.

    Merge it over a whole sample (collector by collector, operation by operation). ``tenant`` only names ids.
    """
    return render_sample(sections, tenant=tenant)[0]


def view_gaps(sections: dict[str, Any]) -> list[str]:
    """The sections ``sample_fragment`` leaves out because the Graph shapes cannot hold their model value."""
    return render_sample(sections)[1]


def export_only(sections: dict[str, Any]) -> list[str]:
    """The sections only the export can carry (``view_gaps``)."""
    return view_gaps(sections)


def new_id(tenant: str, kind: str, index: int) -> str:
    return _stable_guid(f"{tenant}:{kind}:{index}")
