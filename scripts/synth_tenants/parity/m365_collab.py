"""SharePoint, Teams, Power Platform and Power BI sections of the M365 parity tenant (slice E3).

One model, two views. The model holds each section in the shape of the value-rule vectors' ``sections`` (the rule input);
``sample_view`` renders the collector payloads our offline replay reads (the Graph and admin-API side) and
``export_view`` renders the ScubaGear ``ProviderSettingsExport`` keys. Both are pure functions of the model sections and
never raise: a value neither side's raw evidence could hold in that shape is rendered literally (export) or left out
(sample), so the replay sees it as the failed read it is and lane B lists the difference.

Sections: SHAREPOINT ``SPO_tenant``; TEAMS ``meeting_policies``, ``broadcast_policies``, ``federation_configuration``,
``client_configuration``, ``app_policies``, ``tenant_app_settings``; POWERPLATFORM ``environment_creation``,
``dlp_policies``, ``tenant_isolation``, ``environment_list``, ``tenant_id``; POWERBI ``powerbi_tenant_settings``,
``powerbi_license_found``, ``powerbi_access_denied_reason``. Teams pools also come from the committed Teams rule vectors.

Cross-slice facts: ``ctx.shared["tenant_id"]`` is this module's tenant GUID (the identity emitter of the AAD slice must
use it for ``identity.organization``); ``powerbi_license_found`` must be read from the model by the licence emitter
(a Power BI plan in ``licensing.subscribedSkus`` exactly when it is true). ``support_sample`` renders just those two
facts so a collab-only replay is possible; an integrated sample replaces it with the AAD slice's own rows.
"""
from __future__ import annotations

import copy
import json
import random
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

from ..core import new_guid
from .draw import Drawer
from .m365_exo import droppable, scuba_config
from .model import REGISTRY, BuildContext
from .mutators import MISSING
from .pools import REPO, Pools

TEAMS_VECTORS = REPO / "tests" / "fixtures" / "teams-rule-vectors-v39.json"
CLEAN_TRIES = 8

SPO = ("SPO_tenant",)
TEAMS = ("meeting_policies", "broadcast_policies", "federation_configuration", "client_configuration",
         "app_policies", "tenant_app_settings")
POWER_PLATFORM = ("environment_creation", "dlp_policies", "tenant_isolation", "environment_list", "tenant_id")
POWER_BI = ("powerbi_tenant_settings", "powerbi_license_found", "powerbi_access_denied_reason")
SECTIONS = (*SPO, *TEAMS, *POWER_PLATFORM, *POWER_BI)
# ScubaGear export command-ledger prefix per provider (``scubagear_export._PROVIDER_SECTIONS``).
LEDGERS = {"SharePoint": SPO, "teams": TEAMS, "powerplatform": POWER_PLATFORM, "powerbi": POWER_BI}
TEAMS_OPERATION = {
    "meeting_policies": "meetingPolicies", "broadcast_policies": "broadcastPolicies",
    "federation_configuration": "tenantFederationConfiguration", "client_configuration": "clientConfiguration",
    "app_policies": "appPermissionPolicies", "tenant_app_settings": "tenantAppSettings",
}

SHARING_CAPABILITY = {0: "disabled", 1: "externalUserSharingOnly", 2: "externalUserAndGuestSharing",
                      3: "existingExternalUserSharingOnly"}
DOMAIN_MODE = {0: "none", 1: "allowList", 2: "blockList"}
SPO_ADMIN_FIELDS = ("ODBSharingCapability", "DefaultSharingLinkType", "DefaultLinkPermission", "FileAnonymousLinkType",
                    "FolderAnonymousLinkType", "RequireAnonymousLinksExpireInDays", "EmailAttestationRequired",
                    "EmailAttestationReAuthDays", "CoreDefaultShareLinkScope", "OneDriveDefaultShareLinkScope",
                    "CoreDefaultShareLinkRole", "OneDriveDefaultShareLinkRole")
# The enum domains the pack shape gate knows (``scuba_projection.PACK_ENUM_DOMAINS``); a clean tenant stays inside them.
SPO_ENUMS = {
    "DefaultLinkPermission": (1, 2), "DefaultSharingLinkType": (1, 2), "FileAnonymousLinkType": (1, 2),
    "FolderAnonymousLinkType": (1, 2), "ODBSharingCapability": (0, 1, 2, 3), "SharingCapability": (0, 1, 2, 3),
    "SharingDomainRestrictionMode": (0, 1),
}
SPO_KEYS = ("DefaultLinkPermission", "DefaultSharingLinkType", "EmailAttestationReAuthDays", "EmailAttestationRequired",
            "FileAnonymousLinkType", "FolderAnonymousLinkType", "ODBSharingCapability",
            "RequireAnonymousLinksExpireInDays", "SharingCapability", "SharingDomainRestrictionMode")
AUTO_ADMITTED = ("Everyone", "EveryoneInCompany", "EveryoneInCompanyExcludingGuests", "EveryoneInSameAndFederatedCompany",
                 "InvitedUsers", "OrganizerOnly")
MEETING_KEYS = ("AllowAnonymousUsersToStartMeeting", "AllowCloudRecording", "AllowExternalParticipantGiveRequestControl",
                "AllowPSTNUsersToBypassLobby", "AutoAdmittedUsers", "Identity")
APP_TYPES = ("AllowedAppList", "BlockedAppList")
CREATION_KEYS = ("disableEnvironmentCreationByNonAdminUsers", "disableTrialEnvironmentCreationByNonAdminUsers",
                 "disablePortalsCreationByNonAdminUsers", "powerPlatform")
POWERBI_SETTINGS = (
    ("PublishToWeb", "Export and sharing settings", "Publish to web"),
    ("AllowGuestUserToAccessSharedContent", "Export and sharing settings", "Allow Azure Active Directory guest users to access Power BI"),
    ("ExternalSharingV2", "Export and sharing settings", "Invite external users to your organization"),
    ("ServicePrincipalAccessPermissionAPIs", "Developer settings", "Allow service principals to use Power BI APIs"),
    ("AllowServicePrincipalsCreateAndUseProfiles", "Developer settings", "Allow service principals to create and use profiles"),
    ("BlockResourceKeyAuthentication", "Developer settings", "Block ResourceKey Authentication"),
    ("RScriptVisual", "R and Python visuals settings", "Interact with and share R and Python visuals"),
    ("EimInformationProtectionEdit", "Information protection", "Allow users to apply sensitivity labels for content"),
)
# The certificate-run skip exactly as the Teams collector writes it, and the marker row the adapter reads it as.
CERTIFICATE_AUTH_MARKER = {"CertificateBasedAuth": True}
CERTIFICATE_SKIP = {"value": [], "status": "skipped", "reason": "teams_powershell_not_supported", "section_scoped": True,
                    "error_class": "teams_powershell_not_supported"}
POWERBI_PLAN = "POWER_BI_STANDARD"
DENIAL = "Power BI Admin API denied access (HTTP {status})"
_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _bool(value: Any) -> bool:
    return type(value) is bool


def _int(value: Any) -> bool:
    return type(value) is int


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _text_or_null(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _is_marker(value: Any) -> bool:
    return isinstance(value, dict) and value.get("collection_status") == "not_collected"


# --- defaults: what a realistic tenant has, varied by the section's own stream ---------------------------------------

def _policy_names(rng: random.Random, prefix: str) -> list[str]:
    return ["Global", *[f"Tag:{prefix}{n}" for n in rng.sample(range(1, 9), rng.choice((0, 0, 1, 2)))]]


def _spo_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{
        "DefaultLinkPermission": rng.choice((1, 2)), "DefaultSharingLinkType": rng.choice((1, 2)),
        "EmailAttestationReAuthDays": rng.choice((0, 7, 30)), "EmailAttestationRequired": rng.random() < 0.5,
        "FileAnonymousLinkType": rng.choice((1, 2)), "FolderAnonymousLinkType": rng.choice((1, 2)),
        "ODBSharingCapability": rng.choice((0, 1, 2, 3)),
        "RequireAnonymousLinksExpireInDays": rng.choice((-1, 0, 7, 14, 30, 31, 45, 60, 90)),
        "SharingCapability": rng.choice((0, 1, 2, 3)), "SharingDomainRestrictionMode": rng.choice((0, 1)),
    }]


def _meeting_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{
        "AllowAnonymousUsersToStartMeeting": rng.random() < 0.3, "AllowCloudRecording": rng.random() < 0.5,
        "AllowExternalParticipantGiveRequestControl": rng.random() < 0.3,
        "AllowPSTNUsersToBypassLobby": rng.random() < 0.3, "AutoAdmittedUsers": rng.choice(AUTO_ADMITTED),
        "Identity": name,
    } for name in _policy_names(rng, "Meetings")]


def _broadcast_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{"BroadcastRecordingMode": rng.choice(("AlwaysEnabled", "AlwaysDisabled", "UserOverride")), "Identity": "Global"}]


def _federation_default(rng: random.Random, ctx: BuildContext) -> Any:
    allowed: list[Any] = []
    if rng.random() < 0.2:
        allowed = [{"AllowedDomain": [f"Domain=partner{n}.example" for n in range(1, rng.randint(2, 4))]}]
    return [{
        "AllowFederatedUsers": rng.random() < 0.6, "AllowPublicUsers": rng.random() < 0.2,
        "AllowTeamsConsumer": rng.random() < 0.4, "AllowTeamsConsumerInbound": rng.random() < 0.3,
        "AllowedDomains": allowed, "Identity": "Global",
    }]


def _client_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{"AllowEmailIntoChannel": rng.random() < 0.5, "Identity": "Global"}]


def _app_policies_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{
        "DefaultCatalogAppsType": rng.choice(APP_TYPES), "GlobalCatalogAppsType": rng.choice(APP_TYPES),
        "Identity": name, "PrivateCatalogAppsType": rng.choice(APP_TYPES),
    } for name in _policy_names(rng, "Apps")]


def _app_settings_default(rng: random.Random, ctx: BuildContext) -> Any:
    names = rng.sample(("DefaultApp", "GlobalApp", "PrivateApp"), rng.choice((0, 1, 3)))
    return [{"CertificateBasedAuth": None, "SettingName": name, "SettingValue": rng.choice(("None", "All", "Some"))}
            for name in names]


def _creation_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{
        "disableEnvironmentCreationByNonAdminUsers": rng.random() < 0.6,
        "disablePortalsCreationByNonAdminUsers": rng.random() < 0.6,
        "disableTrialEnvironmentCreationByNonAdminUsers": rng.random() < 0.6,
        "powerPlatform": {"powerApps": {"disableShareWithEveryone": rng.random() < 0.6}},
    }]


def _dlp_default(rng: random.Random, ctx: BuildContext) -> Any:
    tenant = ctx.shared["tenant_id"]
    policies = []
    for n in range(rng.choice((0, 1, 2, 3))):
        kind = rng.choice(("AllEnvironments", "ExceptEnvironments", "OnlyEnvironments"))
        environments = [{"name": f"Default-{tenant}"}] if kind != "AllEnvironments" else []
        groups = [{"classification": cls, "connectors": [{"id": f"/providers/Microsoft.PowerApps/apis/shared_{name}"}]}
                  for cls, name in (("Confidential", "sql"), ("General", "office365"), ("Blocked", "twitter"))
                  if rng.random() < 0.7]
        policies.append({"name": new_guid(rng), "displayName": f"DLP policy {n + 1}", "environmentType": kind,
                         "environments": environments, "connectorGroups": groups})
    return [{"value": policies}]


def _isolation_default(rng: random.Random, ctx: BuildContext) -> Any:
    return [{"properties": {"isDisabled": rng.random() < 0.5}}]


def _environments_default(rng: random.Random, ctx: BuildContext) -> Any:
    rows = [{"EnvironmentName": f"Default-{ctx.shared['tenant_id']}", "IsDefault": True}]
    rows += [{"EnvironmentName": new_guid(rng), "IsDefault": False} for _ in range(rng.choice((0, 1, 2, 3)))]
    return rows


def _tenant_id_default(rng: random.Random, ctx: BuildContext) -> Any:
    return ctx.shared["tenant_id"]


def _powerbi_settings_default(rng: random.Random, ctx: BuildContext) -> Any:
    rows = []
    for name, group, title in POWERBI_SETTINGS:
        if rng.random() < 0.05:  # a setting the tenant's API version does not list
            continue
        enabled = rng.random() < 0.5
        row: dict[str, Any] = {"canSpecifySecurityGroups": True, "enabled": enabled, "settingName": name,
                               "tenantSettingGroup": group, "title": title}
        if enabled and rng.random() < 0.4:
            row["enabledSecurityGroups"] = [{"graphId": new_guid(rng), "name": f"group-{rng.randint(1, 9)}"}]
        rows.append(row)
    for n in range(rng.choice((0, 0, 1, 2))):
        rows.append({"canSpecifySecurityGroups": True, "enabled": rng.random() < 0.5, "settingName": f"OtherSetting{n + 1}",
                     "tenantSettingGroup": "Other settings", "title": f"Other setting {n + 1}"})
    return rows


def _license_default(rng: random.Random, ctx: BuildContext) -> Any:
    return rng.random() < 0.9


def _denied_default(rng: random.Random, ctx: BuildContext) -> Any:
    return DENIAL.format(status=rng.choice((401, 403))) if rng.random() < 0.05 else ""


DEFAULTS = {
    "SPO_tenant": _spo_default, "meeting_policies": _meeting_default, "broadcast_policies": _broadcast_default,
    "federation_configuration": _federation_default, "client_configuration": _client_default,
    "app_policies": _app_policies_default, "tenant_app_settings": _app_settings_default,
    "environment_creation": _creation_default, "dlp_policies": _dlp_default, "tenant_isolation": _isolation_default,
    "environment_list": _environments_default, "tenant_id": _tenant_id_default,
    "powerbi_tenant_settings": _powerbi_settings_default, "powerbi_license_found": _license_default,
    "powerbi_access_denied_reason": _denied_default,
}


# --- clean-tenant check: the shapes both sample and export carry through unchanged ---------------------------------

def _rows(value: Any, spec: dict[str, Any], *, minimum: int = 1) -> bool:
    return (isinstance(value, list) and len(value) >= minimum and all(
        isinstance(row, dict) and all(key in row and check(row[key]) for key, check in spec.items()) for row in value))


def _spo_ok(value: Any) -> bool:
    if not (isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict) and set(value[0]) == set(SPO_KEYS)):
        return False
    row = value[0]
    return (all(_int(row[k]) and row[k] in domain for k, domain in SPO_ENUMS.items())
            and _bool(row["EmailAttestationRequired"]) and _int(row["EmailAttestationReAuthDays"])
            and row["EmailAttestationReAuthDays"] >= 0 and _int(row["RequireAnonymousLinksExpireInDays"])
            and row["RequireAnonymousLinksExpireInDays"] >= -1)


def _meeting_ok(value: Any) -> bool:
    return (_rows(value, {k: (_text if k in ("AutoAdmittedUsers", "Identity") else _bool) for k in MEETING_KEYS})
            and all(set(row) == set(MEETING_KEYS) and row["AutoAdmittedUsers"] in AUTO_ADMITTED for row in value))


def _allowed_domains_ok(value: Any) -> bool:
    return value == [] or (isinstance(value, list) and all(
        isinstance(item, dict) and isinstance(item.get("AllowedDomain"), list) and item["AllowedDomain"]
        and all(_text(d) for d in item["AllowedDomain"]) for item in value))


def _app_settings_ok(value: Any) -> bool:
    """Settings rows with no certificate flag, or exactly the certificate marker (the two shapes a sample can hold)."""
    return value == [CERTIFICATE_AUTH_MARKER] or (isinstance(value, list) and all(
        isinstance(r, dict) and _text(r.get("SettingName")) and isinstance(r.get("SettingValue", ""), str)
        and r.get("CertificateBasedAuth") is None for r in value))


def _dlp_ok(value: Any) -> bool:
    return (isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict)
            and isinstance(value[0].get("value"), list) and all(isinstance(r, dict) for r in value[0]["value"]))


def _powerbi_ok(value: Any) -> bool:
    return (isinstance(value, list) and all(isinstance(r, dict) and _text(r.get("settingName")) and _bool(r.get("enabled"))
                                            and (r.get("enabledSecurityGroups") is None or (
                                                isinstance(r["enabledSecurityGroups"], list) and all(
                                                    isinstance(g, dict) and _text(g.get("graphId"))
                                                    for g in r["enabledSecurityGroups"])))
                                            for r in value))


def _denied_ok(value: Any) -> bool:
    return value == "" or (isinstance(value, str) and re.fullmatch(r"Power BI Admin API denied access \(HTTP 40[13]\)", value) is not None)


CLEAN_OK = {
    "SPO_tenant": _spo_ok,
    "meeting_policies": _meeting_ok,
    "broadcast_policies": lambda v: _rows(v, {"BroadcastRecordingMode": _text, "Identity": _text}),
    "federation_configuration": lambda v: _rows(v, {"AllowFederatedUsers": _bool, "AllowTeamsConsumer": _bool,
                                                    "AllowTeamsConsumerInbound": _bool, "Identity": _text})
    and all(_allowed_domains_ok(r.get("AllowedDomains", [])) for r in v),
    "client_configuration": lambda v: _rows(v, {"Identity": _text_or_null, "AllowEmailIntoChannel": _bool}),
    "app_policies": lambda v: _rows(v, {"Identity": _text, "DefaultCatalogAppsType": _text, "GlobalCatalogAppsType": _text,
                                        "PrivateCatalogAppsType": _text}),
    "tenant_app_settings": _app_settings_ok,
    "environment_creation": lambda v: isinstance(v, list) and bool(v) and all(
        isinstance(r, dict) and r.keys() & set(CREATION_KEYS) for r in v),
    "dlp_policies": _dlp_ok,
    "tenant_isolation": lambda v: _rows(v, {"properties": lambda p: isinstance(p, dict) and _bool(p.get("isDisabled"))}),
    "environment_list": lambda v: _rows(v, {"EnvironmentName": _text, "IsDefault": _bool}),
    "tenant_id": lambda v: isinstance(v, str) and _GUID.fullmatch(v) is not None,
    "powerbi_tenant_settings": _powerbi_ok,
    "powerbi_license_found": _bool,
    "powerbi_access_denied_reason": _denied_ok,
}


# --- builders -----------------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def _teams_rows() -> tuple[dict[str, Any], ...]:
    document = json.loads(Path(TEAMS_VECTORS).read_text(encoding="utf-8"))
    return tuple(row.get("sections") or {} for row in document["vectors"])


# base pools -> (base digest, base plus the Teams vectors); an entry goes away with its base pools
_MERGED: WeakKeyDictionary[Pools, tuple[str, Pools]] = WeakKeyDictionary()


def _with_teams(base: Pools) -> Pools:
    """The run's pools plus the Teams rule vectors' sections, built again only when the pools change."""
    digest = base.digest()
    cached = _MERGED.get(base)
    if cached is not None and cached[0] == digest:
        return cached[1]
    merged = Pools(base.cap)
    for section, path in base.keys():
        for text in base.values(section, path):
            merged.add(section, path, json.loads(text))
    for sections in _teams_rows():
        merged.add_sections({k: v for k, v in sections.items() if k in TEAMS})
    _MERGED[base] = (digest, merged)
    return merged


def teams_pool_id(base: Pools) -> str:
    """Identifies the pools the Teams sections draw from: the run's pools and the Teams rule vectors together."""
    return _with_teams(base).digest()


def _drawer(ctx: BuildContext, section: str) -> Drawer:
    pools = ctx.drawer.pools
    if section in TEAMS:
        pools = _with_teams(pools)
    elif section == "tenant_id":
        pools = Pools(pools.cap)  # a tenant GUID is never a pooled value, so a clean tenant always has a real one
    return Drawer(ctx.rng, pools, ctx.drawer.mutation, ctx.drawer.mix, ctx.drawer.boosts)


def _spo_value(drawer: Drawer, default: Any) -> Any:
    """``SPO_tenant``: the row has ten fields, so the generic walk would pool one mixed bag; draw the row, then its keys."""
    value = drawer.pick("SPO_tenant", "", default, container=True)
    if value is MISSING or not isinstance(value, list) or value != default:
        return value
    row = drawer.pick("SPO_tenant", "[]", default[0])
    if row is MISSING or not isinstance(row, dict) or row != default[0]:
        return [] if row is MISSING else [row]
    out = {}
    for key, item in row.items():
        picked = drawer.pick("SPO_tenant", f"[].{key}", item)
        if picked is not MISSING:
            out[key] = picked
    return [out]


def _scalar_value(drawer: Drawer, section: str, default: Any) -> Any:
    return drawer.pick(section, "", default)


def _make_builder(section: str):
    default_of, clean_ok = DEFAULTS[section], CLEAN_OK[section]

    def build(ctx: BuildContext) -> Any:
        clean = ctx.drawer.mix.boundary == 0
        default = default_of(ctx.rng, ctx)
        drawer = _drawer(ctx, section)
        value: Any = default
        for _ in range(CLEAN_TRIES if clean else 1):
            del drawer.draws[:]
            if section == "SPO_tenant":
                value = _spo_value(drawer, default)
            elif section in ("tenant_id", "powerbi_license_found", "powerbi_access_denied_reason"):
                value = _scalar_value(drawer, section, default)
            else:
                value = drawer.fill(section, default)
            if not clean or clean_ok(value):
                break
        else:
            del drawer.draws[:]
            value = copy.deepcopy(default)
        ctx.drawer.draws.extend(drawer.draws)
        return _keys_once(section, value)

    return build


# Sections whose rows a read returns once per key: the Power BI admin API lists each tenant setting once, and the Teams
# app settings read returns one row per setting name. Rows drawn field by field from the pools can repeat a key with
# another value, which no tenant has (ScubaGear's keyed rules then stop on an OPA conflict: PowerBIConfig.rego:50,
# TeamsConfig.rego:501, 668, 835).
APP_SETTINGS_COMMAND = "Get-M365UnifiedTenantSettings"
KEYED = {"powerbi_tenant_settings": "settingName", "tenant_app_settings": "SettingName"}


# Sections a read returns as one object (Get-TenantSettings, the tenant isolation policy): a second row that disagrees
# with the first is no read, and ScubaGear answers it with one passing and one failing test row. An exact copy (a
# repeated page) stays.
SINGLE = ("environment_creation", "tenant_isolation")


def _keys_once(section: str, value: Any) -> Any:
    """The rows of a keyed section with a repeated key dropped after its first row (other rows untouched); the rows of
    a single-object section that differ from its first row."""
    if section in SINGLE and isinstance(value, list) and value:
        return [row for row in value if row == value[0]]
    key = KEYED.get(section)
    if key is None or not isinstance(value, list):
        return value
    seen: set[str] = set()
    out = []
    for row in value:
        name = row.get(key) if isinstance(row, dict) else None
        if isinstance(name, str):
            if name in seen:
                continue
            seen.add(name)
        out.append(row)
    return out


def _tenant_id(ctx: BuildContext) -> Any:
    """Builds ``tenant_id`` after fixing the tenant's GUID in ``ctx.shared`` for every collab builder and the AAD slice."""
    ctx.shared.setdefault("tenant_id", new_guid(ctx.rng))
    return _make_builder("tenant_id")(ctx)


def register() -> None:
    for section in SECTIONS:
        if section == "tenant_id":
            REGISTRY.register("m365", section, _tenant_id, order=1)
        else:
            REGISTRY.register("m365", section, droppable(section, _make_builder(section)), order=20)


# --- views ----------------------------------------------------------------------------------------------------------

def _dict_rows(value: Any) -> list[dict[str, Any]] | None:
    return value if isinstance(value, list) and all(isinstance(r, dict) for r in value) else None


def _spo_sample(value: Any) -> dict[str, Any]:
    rows = _dict_rows(value)
    if rows is None or len(rows) != 1:
        return {}
    row = rows[0]
    graph: dict[str, Any] = {}
    capability = row.get("SharingCapability")
    if "SharingCapability" in row:
        graph["sharingCapability"] = SHARING_CAPABILITY.get(capability, capability) if _int(capability) else capability
    mode = row.get("SharingDomainRestrictionMode")
    if "SharingDomainRestrictionMode" in row:
        graph["sharingDomainRestrictionMode"] = DOMAIN_MODE.get(mode, mode) if _int(mode) else mode
    admin = {key: row[key] for key in SPO_ADMIN_FIELDS if key in row}
    return {"sharepoint_access": {"sharePointSettings": graph},
            "sharepoint_admin": {"tenantSettings": {"status": "ok", "value": [admin]}}}


def _teams_sample(sections: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for section, operation in TEAMS_OPERATION.items():
        rows = _dict_rows(sections.get(section))
        if rows is None:
            continue
        if section == "federation_configuration":
            rows = [{**r, "AllowedDomains": "AllowAllKnownDomains" if r.get("AllowedDomains") == [] else r.get("AllowedDomains")}
                    if "AllowedDomains" in r else dict(r) for r in rows]
            # A run also reads whether user policies may replace the organisation-wide list; the model has none.
            rows = [{"CustomizeFederation": False, **r} for r in rows]
        if section == "tenant_app_settings" and rows == [CERTIFICATE_AUTH_MARKER]:
            payload[operation] = dict(CERTIFICATE_SKIP)  # an app-only certificate run cannot read the org-wide app settings
            continue
        if section == "tenant_app_settings" and any("SettingName" not in r for r in rows):
            continue  # not a settings read nor the certificate skip: the replay sees an absent read
        payload[operation] = {"value": copy.deepcopy(rows)}
    return {"teams_policy": payload} if payload else {}


def _platform_sample(sections: dict[str, Any]) -> dict[str, Any]:
    platform: dict[str, Any] = {}
    for section, operation in (("environment_creation", "environmentCreation"), ("tenant_isolation", "tenantIsolation")):
        rows = _dict_rows(sections.get(section))
        if rows is not None:
            platform[operation] = {"value": copy.deepcopy(rows)}
    dlp = sections.get("dlp_policies")
    if isinstance(dlp, list) and len(dlp) == 1 and isinstance(dlp[0], dict) and _dict_rows(dlp[0].get("value")) is not None:
        platform["dlpPolicyScopes"] = {"value": copy.deepcopy(dlp[0]["value"])}
    environments = _dict_rows(sections.get("environment_list"))
    if environments is not None:
        platform["environments"] = {"value": [{"name": r.get("EnvironmentName"), "is_default": r.get("IsDefault")}
                                              for r in environments]}
    power_bi: dict[str, Any] = {}
    settings = _dict_rows(sections.get("powerbi_tenant_settings"))
    if settings is not None:
        power_bi["tenantSettings"] = {"value": copy.deepcopy(settings)}
    reason = sections.get("powerbi_access_denied_reason")
    if isinstance(reason, str):
        status = 401 if "401" in reason else 403
        power_bi["accessState"] = {"value": [{"denied": reason != "", "http_status": status if reason else 200}]}
    out: dict[str, Any] = {}
    if platform:
        out["power_platform"] = platform
    if power_bi:
        out["power_bi"] = power_bi
    return out


def sample_view(sections: dict[str, Any]) -> dict[str, Any]:
    """Collector payloads for ``auditex run --offline --sample``: collector name to operation to envelope."""
    out: dict[str, Any] = {}
    for part in (_spo_sample(sections.get("SPO_tenant")), _teams_sample(sections), _platform_sample(sections)):
        out.update(part)
    return copy.deepcopy(out)


def support_sample(sections: dict[str, Any]) -> dict[str, Any]:
    """The two facts the sample needs from the AAD slice's collectors: the tenant GUID and the Power BI licence."""
    out: dict[str, Any] = {}
    tenant = sections.get("tenant_id")
    if isinstance(tenant, str):
        out["identity"] = {"organization": {"value": [{"id": tenant}]}}
    found = sections.get("powerbi_license_found")
    if _bool(found):
        plans = [{"servicePlanId": new_guid(random.Random(tenant or "")), "servicePlanName": POWERBI_PLAN,
                  "provisioningStatus": "Success"}] if found else []
        out["licensing"] = {"subscribedSkus": {"value": [{"skuPartNumber": "ENTERPRISEPACK", "servicePlans": plans}]}}
    return out


def _sample_holds(section: str, value: Any) -> bool:
    """Whether ``sample_view`` writes ``value`` as a collector would return it (the mirror of its own guards)."""
    rows = _dict_rows(value)
    if section == "SPO_tenant":
        return rows is not None and len(rows) == 1
    if section == "tenant_app_settings":
        return rows is not None and (rows == [CERTIFICATE_AUTH_MARKER] or all("SettingName" in r for r in rows))
    if section == "dlp_policies":
        return (isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict)
                and _dict_rows(value[0].get("value")) is not None)
    if section == "powerbi_access_denied_reason" or section == "tenant_id":
        return isinstance(value, str)
    if section == "powerbi_license_found":
        return _bool(value)
    return rows is not None


def export_only(sections: dict[str, Any]) -> list[str]:
    """The sections only the export can carry: a model value the collectors never return in that shape (the sample
    leaves it out, and the replay would read the base tenant or nothing in its place). The shape is the one a clean
    tenant keeps (``CLEAN_OK``): every property of a row present in its own type, which is what a collector returns."""
    held = {s for s in SECTIONS if s in sections and not _is_marker(sections[s])
            and not (_sample_holds(s, sections[s]) and CLEAN_OK[s](sections[s]))}
    if "powerbi_license_found" not in sections:
        # The sample says "no Power BI plan" by leaving the plan out of the licence read, so it cannot say "licence
        # read missing", which is what an export without the key means.
        held.add("powerbi_license_found")
    return sorted(held)


def export_view(sections: dict[str, Any]) -> dict[str, Any]:
    """ScubaGear ``ProviderSettingsExport`` keys: each section as is, the command ledgers and the default Teams config."""
    out: dict[str, Any] = {}
    present: set[str] = set()
    for section in SECTIONS:
        if section in sections and not _is_marker(sections[section]):
            out[section] = copy.deepcopy(sections[section])
            present.update(prefix for prefix, owned in LEDGERS.items() if section in owned)
    for prefix in sorted(present):
        out[f"{prefix}_successful_commands"] = ["Get-Mock"]
        out[f"{prefix}_unsuccessful_commands"] = []
    if isinstance(out.get("tenant_app_settings"), list) and CERTIFICATE_AUTH_MARKER not in out["tenant_app_settings"]:
        # These settings were read, also when there are none; the importer takes that from the ledger alone.
        out["teams_successful_commands"].append(APP_SETTINGS_COMMAND)
    if "teams" in present:
        out["scuba_config"] = scuba_config(sections)
    return out


register()
