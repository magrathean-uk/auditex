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
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..core import days_before, new_guid
from .draw import Draw
from .m365_exo import conform, droppable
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
# The eight highly privileged roles of the baseline; a test compares them with the engine's list.
BASELINE_ROLE_IDS = {
    "Global Administrator": "62e90394-69f5-4237-9190-012177145e10",
    "Privileged Role Administrator": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
    "SharePoint Administrator": "f28a1f50-f6e7-4571-818b-6a12f2af6b6c",
    "Exchange Administrator": "29232cdf-9323-42fd-ade2-1d097af3e4de",
    "Hybrid Identity Administrator": "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",
    "Application Administrator": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
    "Cloud Application Administrator": "158c047a-c907-4556-b7ef-446551a6b5f7",
}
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
        return _clean(ctx.section, rows, [_conform_row(ctx.section, d, v) for d, v in zip(rows, value, strict=True)])
    value = [row for row in value if row is not MISSING]
    if ctx.drawer.mix.boundary > 0 and ctx.rng.random() < 0.05:
        return ctx.pick("", value, container=True)
    return value


def _clean(section: str, defaults: list[Any], rows: list[Any]) -> list[Any]:
    """A clean section's rows, each a row Graph can return (the default row stands in for one that is not), and the
    section whole when the rows still cannot stand together (an id twice, a plan under two names)."""
    row_ok = ROW_OK.get(section)
    if row_ok is not None:
        rows = [row if row_ok(row) else copy.deepcopy(default) for default, row in zip(defaults, rows, strict=True)]
    section_ok = SECTION_OK.get(section)
    if section_ok is not None and not section_ok(rows):
        return copy.deepcopy(defaults)
    return rows


# The fields each rule kind's Graph type carries; a field of another kind (a ``Setting`` on a notification rule, from
# the vectors' Rego unit-test rows) is on no rule Graph returns, so the exporter never writes it.
RULE_KIND_FIELDS = {
    "Expiration": frozenset({"IsExpirationRequired", "MaximumDuration"}),
    "Notification": frozenset({"NotificationRecipients", "NotificationType"}),
    "Approval": frozenset({"Setting"}),
    "Enablement": frozenset({"EnabledRules"}),
    "AuthenticationContext": frozenset({"IsEnabled", "ClaimValue"}),
}


def _graph_rule(rule: Any) -> bool:
    """Whether a rule row is one Graph returns: a known id with the fields its kind always carries and none another
    kind carries."""
    if not (isinstance(rule, dict) and rule.get("Id") in GRAPH_RULE_IDS):
        return False
    kind = rule["Id"].split("_", 1)[0]
    if any(key in fields for other, fields in RULE_KIND_FIELDS.items() if other != kind for key in rule):
        return False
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
    if section == "authentication_method" and isinstance(out, dict):
        # A method configuration is named by its id and keeps it, as the rows' own names do elsewhere.
        for config, held in zip(out.get("authentication_method_feature_settings") or [],
                                default.get("authentication_method_feature_settings") or [], strict=False):
            config["Id"] = held["Id"]
    if section == "authorization_policies" and isinstance(out, dict):
        if out.get("GuestUserRoleId") not in GUEST_ROLES:
            out["GuestUserRoleId"] = default["GuestUserRoleId"]
        if out.get("AllowInvitesFrom") not in INVITES:
            out["AllowInvitesFrom"] = default["AllowInvitesFrom"]
    return out


# ----------------------------------------------------------------------------------------------------------------------
# What Graph can return. The sample view carries only values the real collectors return, in their shapes; a section whose
# model value is not one is left out of it and named by ``view_gaps`` (export-only: lane B does not count it). Graph
# returns every property of a resource (null when unset), never a wrong type, and one id once.

def _is_text(value: Any) -> bool:
    return isinstance(value, str)


def _is_strings(value: Any) -> bool:
    """A list of strings; Graph's null list is read as empty, so null passes."""
    return value is None or (isinstance(value, list) and all(isinstance(v, str) for v in value))


def _is_flag(value: Any) -> bool:
    return type(value) is bool


def _text_or_null(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _object(spec: dict[str, Any]) -> Any:
    """A check for a JSON object holding every key of ``spec`` with a value its check accepts (extra keys are Graph
    properties this model does not name)."""
    def check(value: Any) -> bool:
        return isinstance(value, dict) and all(key in value and rule(value[key]) for key, rule in spec.items())
    return check


def _or_null(rule: Any) -> Any:
    return lambda value: value is None or rule(value)


def _each(rule: Any) -> Any:
    return lambda value: isinstance(value, list) and all(rule(item) for item in value)


def _one_of(domain: tuple[str, ...]) -> Any:
    return lambda value: isinstance(value, str) and value in domain


_CA_GUESTS = _or_null(_object({"GuestOrExternalUserTypes": _text_or_null}))
_CA_ROW = _object({
    "DisplayName": _is_text, "State": _one_of(CA_STATES),
    "Conditions": _object({
        "Applications": _object({k: _is_strings for k in ("ExcludeApplications", "IncludeApplications", "IncludeUserActions")}),
        "ClientAppTypes": _is_strings, "SignInRiskLevels": _is_strings, "UserRiskLevels": _is_strings,
        "AgentIdRiskLevels": _text_or_null,
        "ClientApplications": _or_null(_object({"IncludeAgentIdServicePrincipals": _is_strings})),
        "AuthenticationFlows": _or_null(_object({"TransferMethods": _text_or_null})),
        "Users": _object({**{k: _is_strings for k in ("ExcludeGroups", "ExcludeRoles", "ExcludeUsers", "IncludeRoles",
                                                       "IncludeUsers")}, "ExcludeGuestsOrExternalUsers": _CA_GUESTS})}),
    "GrantControls": _or_null(_object({
        "BuiltInControls": _is_strings,
        "AuthenticationStrength": _or_null(_object({"AllowedCombinations": _is_strings}))})),
})
_AUTHORIZATION_ROW = _object({
    "Id": lambda v: isinstance(v, str) and bool(v), "GuestUserRoleId": _one_of(GUEST_ROLES),
    "AllowInvitesFrom": _one_of(INVITES), "DefaultUserRolePermissions": _object({"AllowedToCreateApps": _is_flag}),
    # Graph returns permissionGrantPoliciesAssigned as a list, never null, and the replay withholds a null one.
    "PermissionGrantPolicyIdsAssignedToDefaultUserRole": lambda v: v is not None and _is_strings(v),
})
_TARGET = _object({"Id": _text_or_null})
FEATURE_STATES = ("enabled", "disabled", "default")
MIGRATION_STATES = ("preMigration", "migrationInProgress", "migrationComplete", "unknownFutureValue")
METHOD_IDS = ("MicrosoftAuthenticator", "Sms", "Voice", "Email", "Fido2", "SoftwareOath", "HardwareOath",
              "TemporaryAccessPass", "X509Certificate", "QRCodePin")  # gitleaks:allow (Graph's method configuration names)
_FEATURE_BLOCK = _or_null(_object({"State": _one_of(FEATURE_STATES), "IncludeTarget": _or_null(_TARGET),
                                   "ExcludeTarget": _or_null(_TARGET)}))
_METHOD_CONFIG = _object({"Id": _one_of(METHOD_IDS), "State": _one_of(("enabled", "disabled"))})
_DIRECTORY_SETTING = _object({
    "DisplayName": _is_text, "Id": lambda v: isinstance(v, str) and bool(v), "TemplateId": _is_text,
    "Values": _each(_object({"Name": _is_text, "Value": _text_or_null}))})
RESTRICTION_TYPES = ("passwordAddition", "customPasswordAddition", "symmetricKeyAddition", "passwordLifetime",
                     "symmetricKeyLifetime", "trustedCertificateAuthority", "asymmetricKeyLifetime")
_DURATION = re.compile(r"P(?=\d|T\d)(\d+Y)?(\d+M)?(\d+W)?(\d+D)?(T(?=\d)(\d+H)?(\d+M)?(\d+S)?)?")


def _is_duration(value: Any) -> bool:
    return value is None or (isinstance(value, str) and _DURATION.fullmatch(value) is not None)


_RESTRICTION = _object({"RestrictionType": _one_of(RESTRICTION_TYPES), "State": _one_of(("enabled", "disabled")),
                        "RestrictForAppsCreatedAfterDateTime": _graph_date, "MaxLifetime": _is_duration})
_SCOPE = _or_null(_object({"KeyCredentials": _or_null(_each(_RESTRICTION)), "PasswordCredentials": _or_null(_each(_RESTRICTION))}))
_DEFAULT_POLICY = _object({"DisplayName": _is_text, "Id": lambda v: isinstance(v, str) and bool(v), "IsEnabled": _is_flag,
                           "ApplicationRestrictions": _SCOPE, "ServicePrincipalRestrictions": _SCOPE})


def _graph_risky_row(row: Any) -> bool:
    """A risky classification row as the exporter writes it: an app the catalogue knows, and at least one permission
    (the exporter writes a row only when the count is above zero) that app's catalogue lists."""
    catalogue = _risky_catalogue()
    if not (_object({"AppId": _is_text, "DisplayName": _is_text, "ObjectId": _is_text,
                      "RiskyPermClassifications": _each(_is_text)})(row) and row["AppId"] in catalogue["resources"]
            and row["RiskyPermClassifications"]):
        return False
    delegated = catalogue["permissions"].get(catalogue["resources"][row["AppId"]], {}).get("Delegated", {})
    return {v["Name"] for v in delegated.values()} >= set(row["RiskyPermClassifications"])


def _graph_authentication_row(row: Any) -> bool:
    """The authentication methods row: the policy (migration state text or null) and each configuration once by id."""
    if not _object({"authentication_method_policy": _object({"PolicyMigrationState": _or_null(
            _one_of(MIGRATION_STATES))})})(row):
        return False
    configs = row.get("authentication_method_feature_settings")
    if not (isinstance(configs, list) and all(_METHOD_CONFIG(c) for c in configs) and _ids_once(configs)):
        return False
    for config in configs:
        features = config.get("FeatureSettings")
        if "IsSoftwareOathEnabled" in config and not _is_flag(config["IsSoftwareOathEnabled"]):
            return False
        if features is not None and not (isinstance(features, dict) and all(
                _FEATURE_BLOCK(features[k]) for k in ("DisplayAppInformationRequiredState",
                                                      "DisplayLocationInformationRequiredState") if k in features)):
            return False
    return True


def _graph_plans(plans: Any) -> bool:
    """Service plans as a licence read returns them: each plan once, id and name both text, and a Microsoft plan under
    its own id (``AAD_PREMIUM_P2`` never carries P1's)."""
    if not (isinstance(plans, list) and all(_object({"ServicePlanId": _is_text, "ServicePlanName": _is_text})(p) for p in plans)):
        return False
    known = dict(_PLANS)
    ids, names = [p["ServicePlanId"] for p in plans], [p["ServicePlanName"] for p in plans]
    return (len(set(ids)) == len(ids) and len(set(names)) == len(names)
            and all(known.get(p["ServicePlanName"], p["ServicePlanId"]) == p["ServicePlanId"] for p in plans)
            and all(p["ServicePlanName"] == next((n for n, i in _PLANS if i == p["ServicePlanId"]), p["ServicePlanName"])
                    for p in plans))


def _graph_app_policy(row: Any) -> bool:
    """A custom app management policy as the exporter writes it: every entry carries the policy-level AppliesTo."""
    if not _object({"Id": lambda v: isinstance(v, str) and bool(v), "DisplayName": _is_text, "IsEnabled": _is_flag,
                    "AppliesTo": _each(_object({"Id": lambda v: isinstance(v, str) and bool(v)})),
                    "Restrictions": _SCOPE})(row):
        return False
    entries = [e for kind in (row["Restrictions"] or {}).values() for e in kind or []]
    return all(e.get("AppliesTo") == row["AppliesTo"] for e in entries)


def _graph_role(row: dict[str, Any]) -> bool:
    """A role row as Graph and the exporter return it: its rules are its own (the exporter stamps every rule with the
    role's name as ``RuleSource``), each a rule Graph returns, and its assignments carry a principal and dates."""
    rules, assignments = row.get("Rules"), row.get("Assignments")
    return (isinstance(rules, list) and all(
        _graph_rule(r) and r.get("RuleSource") == row.get("DisplayName") and isinstance(r.get("RuleSourceType"), str)
        for r in rules)
        and isinstance(assignments, list) and all(
            isinstance(a, dict) and isinstance(a.get("PrincipalId"), str) and "StartDateTime" in a and "EndDateTime" in a
            and _graph_date(a["StartDateTime"]) and _graph_date(a["EndDateTime"]) for a in assignments))


def _ids_once(rows: Any) -> bool:
    ids = [r.get("Id") for r in rows if isinstance(r, dict)]
    return len(set(map(json.dumps, ids))) == len(ids)


# The checks a clean tenant's rows and sections pass (``_clean``): the model's sections whose values Graph can return.
ROW_OK = {
    "conditional_access_policies": _CA_ROW, "authorization_policies": _AUTHORIZATION_ROW,
    "authentication_method": _graph_authentication_row, "directory_settings": _DIRECTORY_SETTING,
    "default_app_management_policy": _DEFAULT_POLICY, "app_management_policies": _graph_app_policy,
    "risky_delegated_permission_classifications": _graph_risky_row,
}
SECTION_OK = {
    "service_plans": _graph_plans, "authorization_policies": _ids_once, "directory_settings": _ids_once,
    "app_management_policies": _ids_once,
}


def _need(condition: bool) -> None:
    if not condition:
        raise ValueError("a value Graph cannot return")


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
            # The exporter stamps every rule of a role with the role's own name, whatever the pooled row carried.
            row["Rules"] = [{**rule, "RuleSource": row["DisplayName"], "RuleSourceType": "Directory Role"}
                            for rule in _conform_rules(row["Rules"], default_rules)]
            row["Assignments"] = [a if set(a) == set(d) and all(_graph_date(a[k]) for k in ("StartDateTime", "EndDateTime"))
                                  else d for a, d in zip(row["Assignments"], default_assignments, strict=True)]
        if row["Rules"] is MISSING:
            del row["Rules"]
    if ctx.drawer.mix.boundary > 0 and ctx.rng.random() < 0.05:
        return ctx.pick("", rows, container=True)
    return rows


def _build_ca(ctx: BuildContext) -> Any:
    roles = ctx.shared.get("aad_roles_used") or ["Global Administrator"]
    drawn = _draw(ctx, default_conditional_access(roles, agents=ctx.rng.random() < 0.4))
    if isinstance(drawn, list) and ctx.drawer.mix.boundary > 0 and ctx.rng.random() < CA_NONE_SHARE:
        # F1 coverage: a tenant with no Conditional Access policy at all (Graph returns an empty list).
        ctx.drawer.draws.append(Draw(ctx.section, "", "boundary", "no_policies"))
        return []
    return drawn


CA_NONE_SHARE = 0.2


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


@lru_cache(maxsize=1)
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
    REGISTRY.register(PROVIDER, _section, droppable(_section, _builder), _order)


# ----------------------------------------------------------------------------------------------------------------------
# Views.

def export_fragment(sections: dict[str, Any]) -> dict[str, Any]:
    """The AAD keys of a ScubaGear provider export: each present section as is, and the command ledger."""
    out = {name: copy.deepcopy(sections[name]) for name in SECTIONS if name in sections}
    out.update({key: [] for key in LEDGER})
    return out


def baseline_roles(sections: dict[str, Any]) -> dict[str, Any]:
    """The sections with the eight highly privileged roles alone, each with a row, as ScubaGear's exporter writes them.

    A real export never lists another administrator role, and a real tenant always defines all eight, so both views of a
    tenant are compared on this form.
    """
    ids = BASELINE_ROLE_IDS
    out = copy.deepcopy(sections)
    users = out.get("privileged_users")
    if isinstance(users, dict):
        for key, entry in list(users.items()):
            if isinstance(entry, dict) and isinstance(entry.get("roles"), list):
                entry["roles"] = [role for role in entry["roles"] if role in ids]
                if not entry["roles"]:
                    del users[key]
    roles = out.get("privileged_roles")
    if isinstance(roles, list) and roles and all(isinstance(row, dict) for row in roles):
        rows = [{**row, "RoleTemplateId": ids[row["DisplayName"]]} for row in roles if row.get("DisplayName") in ids]
        present = {row["DisplayName"] for row in rows}
        out["privileged_roles"] = rows + [
            {"Assignments": [], "DisplayName": name, "RoleTemplateId": role_id, "Rules": _rules(name, 180)}
            for name, role_id in ids.items() if name not in present]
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
        for number, (_key, entry) in enumerate(sorted(users.items()), 1):
            if not isinstance(entry, dict):
                continue
            _need(isinstance(entry.get("id"), str) and isinstance(entry.get("DisplayName"), str)
                  and _text_or_null(entry.get("OnPremisesImmutableId")))
            principal = entry["id"]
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
        _need(_graph_role(row))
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
            if str(rule.get("Id")).startswith("Notification_"):
                graph.setdefault("notificationLevel", "All")  # Graph always returns the level; the model leaves it out
            rules.append({"policyId": policy, "id": rule.get("Id"), "@odata.type": "#microsoft.graph.unifiedRoleManagementPolicyRule",
                          **graph})
    fanout = {"fanout_scope": "directory_role_policies", "fanout_limit": 250, "input_record_count": len(roles),
              "input_complete": True, "input_collection_limited": False, "fanout_total": len(roles),
              "fanout_target_count": len(roles), "fanout_omitted_count": 0, "failed_operation_count": 0,
              "malformed_rule_count": 0, "collection_truncated": False, "fanout_complete": True}
    return {"roleAssignmentScheduleInstances": _rows(instances),
            "roleManagementPolicyAssignments": _rows(policy_assignments),
            "roleManagementPolicyRules": {"fanout": fanout, "collection_truncated": False, "value": rules}}


def _risky_rows(rows: Any) -> list[dict[str, Any]]:
    _need_list(rows)
    catalogue = _risky_catalogue()
    out = []
    for row in rows if isinstance(rows, list) else []:
        _need(_graph_risky_row(row))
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
    _need(_graph_authentication_row(row))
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
                out.setdefault("identity_governance", {}).update(_governance_part(sections, tenant, names))

        part(("privileged_roles",), governance)

        def schedules() -> None:
            # The effective administrator set reads the schedule lists beside the directory role assignments, so the
            # users' reads stand whether or not the role rules could be written (a tenant without PIM activity: empty).
            if "privileged_users" in sections:
                out.setdefault("identity_governance", {}).update(
                    {"roleAssignmentSchedules": _rows([]), "roleEligibilitySchedules": _rows([])})

        part(("privileged_users",), schedules)

    def domains() -> None:
        out.setdefault("identity", {}).update(_domains_part(sections))

    part(("domain_settings",), domains)

    def conditional() -> None:
        ca = sections["conditional_access_policies"]
        _need_list(ca)
        _need(all(_CA_ROW(p) for p in ca))
        if isinstance(ca, list):
            out["conditional_access"] = {"conditionalAccessPolicies": _rows([
                {"id": new_id(tenant, "ca", i), **_lower_first(p)} if isinstance(p, dict) else p for i, p in enumerate(ca)])}

    part(("conditional_access_policies",), conditional)

    def authorization() -> None:
        authz = sections["authorization_policies"]
        _need_list(authz)
        _need(all(_AUTHORIZATION_ROW(r) for r in authz))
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
        _need(all(_DIRECTORY_SETTING(r) for r in sections["directory_settings"]))
        if isinstance(sections["directory_settings"], list):
            _unique([r.get("Id") for r in sections["directory_settings"] if isinstance(r, dict)])
            out.setdefault("consent_policy", {})["directorySettings"] = _rows(_lower_first(sections["directory_settings"]))

    part(("directory_settings",), directory_settings)

    def default_policy() -> None:
        default = sections["default_app_management_policy"]
        if not (isinstance(default, list) and len(default) == 1 and isinstance(default[0], dict)):
            raise ValueError("one policy object required")
        _need(_DEFAULT_POLICY(default[0]))
        if isinstance(default, list) and len(default) == 1 and isinstance(default[0], dict):
            out.setdefault("consent_policy", {})["defaultAppManagementPolicy"] = _rows([_lower_first(default[0])])

    part(("default_app_management_policy",), default_policy)

    def custom_policies() -> None:
        custom = sections["app_management_policies"]
        _need_list(custom)
        _need(all(_graph_app_policy(r) for r in custom))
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
        _need(_graph_plans(listed))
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


# Reads that are never empty: a tenant always has its one authorization policy and its Global Administrator role, so
# an empty list is no read Graph returns (the export reads it as an empty section, the replay as an uncollected one).
NEVER_EMPTY = ("authorization_policies", "privileged_roles")


def view_gaps(sections: dict[str, Any]) -> list[str]:
    """The sections ``sample_fragment`` leaves out because the Graph shapes cannot hold their model value."""
    gaps = render_sample(sections)[1]
    return sorted({*gaps, *(s for s in NEVER_EMPTY if sections.get(s) == [])})


def export_only(sections: dict[str, Any]) -> list[str]:
    """The sections only the export can carry (``view_gaps``)."""
    return view_gaps(sections)


def new_id(tenant: str, kind: str, index: int) -> str:
    return _stable_guid(f"{tenant}:{kind}:{index}")
