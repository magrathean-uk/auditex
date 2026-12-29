"""External sharing and federation settings, read the way the rules need them.

The tenant sharing settings reach Auditex in more than one spelling: Microsoft Graph
``/admin/sharepoint/settings`` returns camelCase names and string enums
(``sharingCapability: "externalUserAndGuestSharing"``), the SharePoint Online Management Shell
returns PascalCase names and, in some exports, the enum's integer (``SharingCapability: 2``). The
Teams ``Get-CsTenantFederationConfiguration`` allow list is an object rather than a list. This module
turns each into one canonical value, and anything it does not recognise into ``None`` (unknown),
never into a pass and never into a failure. The grading helpers sit beside the parsers so that
normalization, the finding builders and baseline alignment agree on what a setting means.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .federation_evidence import dns_name

SECTION = "sharepoint_tenant_settings"
KIND = "sharepoint_tenant_settings"

CAPABILITY_DISABLED = "disabled"
CAPABILITY_EXISTING_GUESTS = "existingExternalUserSharingOnly"
CAPABILITY_GUESTS = "externalUserSharingOnly"
CAPABILITY_ANYONE = "externalUserAndGuestSharing"

# Least to most permissive. A site cannot be more permissive than the tenant, so a site whose own
# value ranks above the tenant's is an inconsistency worth listing.
_CAPABILITY_RANK = {
    CAPABILITY_DISABLED: 0,
    CAPABILITY_EXISTING_GUESTS: 1,
    CAPABILITY_GUESTS: 2,
    CAPABILITY_ANYONE: 3,
}
_CAPABILITY_BY_NAME = {name.lower(): name for name in _CAPABILITY_RANK}
# ``SharingCapability`` as the SharePoint Online Management Shell numbers it.
_CAPABILITY_BY_NUMBER = {
    0: CAPABILITY_DISABLED,
    1: CAPABILITY_GUESTS,
    2: CAPABILITY_ANYONE,
    3: CAPABILITY_EXISTING_GUESTS,
}
_DOMAIN_MODE_BY_NUMBER = {0: "none", 1: "allowList", 2: "blockList"}
_DOMAIN_MODES = {"none": "none", "allowlist": "allowList", "blocklist": "blockList"}
# ``SharingLinkType`` as the SharePoint Online Management Shell numbers it.
_LINK_TYPE_BY_NUMBER = {0: "none", 1: "direct", 2: "internal", 3: "anonymous"}
_LINK_TYPES = {
    "none": "none",
    "direct": "direct",
    "specificpeople": "direct",
    "internal": "internal",
    "organization": "internal",
    "organisation": "internal",
    "organizationonly": "internal",
    "anonymous": "anonymous",
    "anonymousaccess": "anonymous",
    "anyone": "anonymous",
}
_ANONYMOUS_LINK_TYPE_BY_NUMBER = {0: "none", 1: "view", 2: "edit"}
_ANONYMOUS_LINK_TYPES = {"none": "none", "view": "view", "edit": "edit"}
DEFAULT_LINK_PERMISSION_BY_NUMBER = {0: "none", 1: "view", 2: "edit"}
SHARING_CAPABILITY_SLIDER_LABELS = {
    0: "Only people in your organization",
    1: "New and existing guests",
    2: "Anyone",
    3: "Existing guests",
}
ANNOTATED_SECTIONS = ("SPO_tenant",)
_CAPABILITY_PROMPT_NAMES = {
    number: f"{name} ({SHARING_CAPABILITY_SLIDER_LABELS[number]})"
    for number, name in _CAPABILITY_BY_NUMBER.items()
}
ENUM_NAME_KEYS = {
    "SharingCapability": _CAPABILITY_PROMPT_NAMES,
    "ODBSharingCapability": _CAPABILITY_PROMPT_NAMES,
    "DefaultSharingLinkType": _LINK_TYPE_BY_NUMBER,
    "DefaultLinkPermission": DEFAULT_LINK_PERMISSION_BY_NUMBER,
    "SharingDomainRestrictionMode": _DOMAIN_MODE_BY_NUMBER,
    "FileAnonymousLinkType": _ANONYMOUS_LINK_TYPE_BY_NUMBER,
    "FolderAnonymousLinkType": _ANONYMOUS_LINK_TYPE_BY_NUMBER,
}

# Anonymous links that expire within this many days, and cannot edit, are a reduced exposure.
ANONYMOUS_LINK_EXPIRY_LIMIT_DAYS = 30

_SETTING_NAMES = {
    "sharing_capability": ("sharingCapability",),
    "onedrive_sharing_capability": ("oneDriveSharingCapability", "odbSharingCapability"),
    "sharing_domain_restriction_mode": ("sharingDomainRestrictionMode",),
    "allowed_domains": ("sharingAllowedDomainList",),
    "blocked_domains": ("sharingBlockedDomainList",),
    "default_sharing_link_type": ("defaultSharingLinkType",),
    "anonymous_link_expiry_days": ("requireAnonymousLinksExpireInDays",),
    "file_anonymous_link_type": ("fileAnonymousLinkType",),
    "folder_anonymous_link_type": ("folderAnonymousLinkType",),
}
# Microsoft's per-service replacements for DefaultSharingLinkType (``SharingScope``: -1 is not explicitly set).
_NEWER_LINK_SCOPES = {
    "core_default_share_link_scope": "coredefaultsharelinkscope",
    "onedrive_default_share_link_scope": "onedrivedefaultsharelinkscope",
}
_SHARING_SCOPE_BY_NUMBER = {-1: "not_set", 0: "anyone", 1: "organization", 2: "specific_people"}


def _key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value.strip())
    return None


def _enum(value: Any, by_number: Mapping[int, str], by_name: Mapping[str, str]) -> str | None:
    if isinstance(value, str):
        name = by_name.get(_key(value))
        if name is not None:
            return name
    number = _integer(value)
    return by_number.get(number) if number is not None else None


def annotate_enum_names(section: str, observed: Any) -> Any:
    """Copy export evidence and name recognised SharePoint enums for prompt readers.

    Only exact export keys in SPO_tenant with integer or integral float values
    are annotated. Unknown values (including booleans and strings) and their
    existing annotations are preserved; recognised names are recomputed.
    Dictionaries nested in dictionaries or lists are included.
    """
    result = deepcopy(observed)
    if section not in ANNOTATED_SECTIONS or not isinstance(result, (dict, list)):
        return result

    def annotate(value: Any) -> None:
        if isinstance(value, dict):
            for child in list(value.values()):
                annotate(child)
            for key, names in ENUM_NAME_KEYS.items():
                if key in value and isinstance(value[key], (int, float)):
                    name = names.get(_integer(value[key]))
                    if name is not None:
                        value[f"{key}_name"] = name
        elif isinstance(value, list):
            for child in value:
                annotate(child)

    annotate(result)
    return result


def canonical_sharing_capability(value: Any) -> str | None:
    """``disabled``, ``existingExternalUserSharingOnly``, ``externalUserSharingOnly``,
    ``externalUserAndGuestSharing``, or ``None`` for a value this tool does not recognise."""
    return _enum(value, _CAPABILITY_BY_NUMBER, _CAPABILITY_BY_NAME)


def capability_rank(value: Any) -> int | None:
    """0 (disabled) to 3 (anyone links) for a recognised capability, else ``None``."""
    capability = canonical_sharing_capability(value)
    return _CAPABILITY_RANK.get(capability) if capability else None


def canonical_domain_restriction_mode(value: Any) -> str | None:
    return _enum(value, _DOMAIN_MODE_BY_NUMBER, _DOMAIN_MODES)


def canonical_link_type(value: Any) -> str | None:
    return _enum(value, _LINK_TYPE_BY_NUMBER, _LINK_TYPES)


def canonical_anonymous_link_type(value: Any) -> str | None:
    return _enum(value, _ANONYMOUS_LINK_TYPE_BY_NUMBER, _ANONYMOUS_LINK_TYPES)


def anonymous_link_expiry_days(value: Any) -> int | None:
    """Days before an anonymous link expires; 0 when links never expire; ``None`` when not read.

    SharePoint reports no expiry as 0 and, on a tenant that never set it, as -1.
    """
    number = _integer(value)
    if number is None:
        return None
    return number if number > 0 else 0


def _domain_count(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        if not all(isinstance(item, str) for item in value):
            return None
        return sum(bool(item.strip()) for item in value)
    if isinstance(value, str):
        return len([item for item in re.split(r"[\s,;]+", value) if item])
    return None


def _setting_values(settings: list[tuple[str, Any]], setting: str) -> list[Any]:
    wanted = {_key(name) for name in _SETTING_NAMES[setting]}
    return [value for name, value in settings if name in wanted]


def tenant_settings_fields(settings: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical sharing settings in a ``sharePointSettings`` payload.

    A setting the payload does not carry is absent from the result (``None``); one it carries in a form
    this tool does not recognise is listed in ``unrecognised`` with its raw text. Domain lists are kept
    as counts only: the names of partner domains are not needed to judge whether a list exists.
    """
    fields: dict[str, Any] = {}
    unrecognised: dict[str, str] = {}
    observed = [(_key(name), value) for name, value in settings.items()]
    parsers = {
        "sharing_capability": canonical_sharing_capability,
        "onedrive_sharing_capability": canonical_sharing_capability,
        "sharing_domain_restriction_mode": canonical_domain_restriction_mode,
        "default_sharing_link_type": canonical_link_type,
        "anonymous_link_expiry_days": anonymous_link_expiry_days,
        "file_anonymous_link_type": canonical_anonymous_link_type,
        "folder_anonymous_link_type": canonical_anonymous_link_type,
    }
    for setting, parse in parsers.items():
        supplied = _setting_values(observed, setting)
        if not supplied:
            continue
        raw = supplied[0]
        parsed = parse(raw)
        if setting in {"sharing_capability", "sharing_domain_restriction_mode", "default_sharing_link_type"} and any(
            parse(value) != parsed for value in supplied[1:]
        ):
            unrecognised[setting] = "conflicting values"
        elif parsed is None and raw not in (None, ""):
            unrecognised[setting] = str(raw)[:80]
        if parsed is not None:
            fields[setting] = parsed
    for name, value in observed:
        for setting, wanted in _NEWER_LINK_SCOPES.items():
            if name != wanted:
                continue
            # A null or empty value is unusable, not absent: it must not let the older setting pass alone.
            if type(value) is int and value in _SHARING_SCOPE_BY_NUMBER:
                fields[setting] = _SHARING_SCOPE_BY_NUMBER[value]
            else:
                unrecognised[setting] = str(value)[:80]
    for setting, count_name in (("allowed_domains", "allowed_domain_count"), ("blocked_domains", "blocked_domain_count")):
        supplied = _setting_values(observed, setting)
        if not supplied:
            continue
        raw = supplied[0]
        count = _domain_count(raw)
        if setting == "allowed_domains":
            if any(_domain_count(value) != count for value in supplied[1:]):
                unrecognised[count_name] = "conflicting values"
            elif count is None and raw is not None:
                unrecognised[count_name] = "unusable list"
        if count is not None:
            fields[count_name] = count
    if unrecognised:
        fields["unrecognised"] = unrecognised
    return fields


# Rules that read a tenant sharing setting. Each rule lists what it needs before it can say anything; a
# requirement is a group of settings of which any one will do (OneDrive reads its own capability when
# the payload has it and SharePoint's otherwise).
CIS_V8_ALLOWLIST_RULE = "sharepoint.cis_v8_domain_allowlist_required"
CIS_V8_DEFAULT_LINK_RULE = "sharepoint.cis_v8_default_link_scope_broad"
CIS_V8_SHARING_RULES = frozenset({CIS_V8_ALLOWLIST_RULE, CIS_V8_DEFAULT_LINK_RULE})
EXTERNAL_SHARING_RULE = "sharepoint.external_sharing_broad"

SETTING_RULES: dict[str, tuple[tuple[str, ...], ...]] = {
    "onedrive.external_sharing_enabled": (("onedrive_sharing_capability", "sharing_capability"),),
    EXTERNAL_SHARING_RULE: (("sharing_capability",),),
    "sharepoint.sharing_domains_unrestricted": (("sharing_capability",), ("sharing_domain_restriction_mode",)),
    "sharepoint.default_link_type_broad": (("default_sharing_link_type",),),
    CIS_V8_ALLOWLIST_RULE: (("sharing_capability",),),
    CIS_V8_DEFAULT_LINK_RULE: (("default_sharing_link_type",),),
}

ADMIN_COLLECTOR = "sharepoint_admin"
# Which collector's reading to prefer when more than one read the same setting. The SharePoint admin API is the source
# of the settings it carries, as in the SCuBA projection.
_COLLECTOR_PREFERENCE = (ADMIN_COLLECTOR, "sharepoint_access", "onedrive_posture")


def _records(snapshot: Mapping[str, Any] | None, section: str) -> list[dict[str, Any]]:
    if not isinstance(snapshot, Mapping):
        return []
    payload = snapshot.get(section)
    rows = payload.get("records") if isinstance(payload, Mapping) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def tenant_settings(snapshot: Mapping[str, Any] | None) -> dict[str, Any]:
    """The tenant sharing settings this run read, merged across the collectors that read them.

    Each setting is the first value any collector's record carries. A bundle written before the
    ``sharepoint_tenant_settings`` section existed has only the tenant value copied onto each OneDrive
    site record; that copy stands in for ``sharing_capability`` so an older bundle still grades.
    ``read`` is True when some record was read at all.
    """
    rows = sorted(
        _records(snapshot, SECTION),
        key=lambda row: _COLLECTOR_PREFERENCE.index(row.get("collector")) if row.get("collector") in _COLLECTOR_PREFERENCE else 99,
    )
    merged: dict[str, Any] = {"read": False, "collectors": []}
    for row in rows:
        if row.get("read_state") != "collected":
            continue
        merged["read"] = True
        merged["collectors"].append(row.get("collector"))
        for name, value in row.items():
            if name in {"kind", "source", "id", "key", "collector", "read_state", "source_name"}:
                continue
            if name == "unrecognised":
                merged.setdefault("unrecognised", {}).update({k: v for k, v in value.items() if k not in merged["unrecognised"]})
            elif name not in merged:
                merged[name] = value
    # The findings name the first collector: the one whose read the sharing rules need, not the opt-in admin read.
    merged["collectors"].sort(key=lambda name: name == ADMIN_COLLECTOR)
    if "sharing_capability" not in merged:
        highest = None
        for site in _records(snapshot, "onedrive_posture_objects"):
            if site.get("sharing_capability_source") == "site":
                continue
            capability = canonical_sharing_capability(site.get("sharing_capability"))
            if capability is not None and (highest is None or _CAPABILITY_RANK[capability] > _CAPABILITY_RANK[highest]):
                highest = capability
        if highest is not None:
            merged["read"] = True
            merged["sharing_capability"] = highest
            merged["sharing_capability_from_sites"] = True
    return merged


def setting_inputs_gap(rule_id: str, snapshot: Mapping[str, Any] | None) -> str | None:
    """Why a sharing-setting rule cannot be judged from ``snapshot``, or ``None`` when it can."""
    if rule_id in CIS_V8_SHARING_RULES:
        return cis_v8_sharing_verdict(rule_id, snapshot)[1]
    if snapshot is None:
        return "inputs_not_available"
    needed = SETTING_RULES.get(rule_id)
    if needed is None:
        return None
    settings = tenant_settings(snapshot)
    if not settings["read"]:
        return "sharepoint_settings_not_collected"
    for alternatives in needed:
        if all(settings.get(setting) is None for setting in alternatives):
            return f"sharing_setting_not_read:{alternatives[-1]}"
    if rule_id == "sharepoint.default_link_type_broad" and settings.get("default_sharing_link_type") == "direct":
        return _newer_link_scope_gap(settings)
    return None


def _consistent_setting(rows: list[dict[str, Any]], name: str) -> tuple[Any, str | None]:
    for row in rows:
        unrecognised = row.get("unrecognised")
        if isinstance(unrecognised, Mapping) and name in unrecognised:
            return None, f"sharing_setting_unusable:{name}"
    values = [row[name] for row in rows if row.get(name) is not None]
    if not values:
        return None, f"sharing_setting_not_read:{name}"
    if any(value != values[0] or type(value) is not type(values[0]) for value in values[1:]):
        return None, f"sharing_settings_disagree:{name}"
    return values[0], None


def cis_v8_sharing_verdict(rule_id: str, snapshot: Mapping[str, Any] | None) -> tuple[bool | None, str | None]:
    """The CIS v8 SharePoint settings verdict, or the reason the evidence cannot establish one."""
    if snapshot is None:
        return None, "inputs_not_available"
    rows = [row for row in _records(snapshot, SECTION) if row.get("read_state") == "collected"]
    if not rows:
        return None, "sharepoint_settings_not_collected"
    if rule_id == CIS_V8_DEFAULT_LINK_RULE:
        setting = "default_sharing_link_type"
        value, gap = _consistent_setting(rows, setting)
        if gap:
            return None, gap
        link_type = canonical_link_type(value)
        if link_type is None:
            return None, f"sharing_setting_unusable:{setting}"
        if link_type not in {"direct", "internal"}:
            return False, None
        for newer in _NEWER_LINK_SCOPES:
            scope, gap = _consistent_setting(rows, newer)
            if gap and gap != f"sharing_setting_not_read:{newer}":
                return None, gap
            if scope not in (None, "not_set", "organization", "specific_people"):
                return None, f"sharing_settings_disagree:{setting}"
        return True, None
    capability, gap = _consistent_setting(rows, "sharing_capability")
    if gap:
        return None, gap
    rank = capability_rank(capability)
    if rank is None:
        return None, "sharing_setting_unusable:sharing_capability"
    if rule_id == EXTERNAL_SHARING_RULE:
        return rank < _CAPABILITY_RANK[CAPABILITY_ANYONE], None
    if rank == 0:
        return True, None
    mode, gap = _consistent_setting(rows, "sharing_domain_restriction_mode")
    if gap:
        return None, gap
    mode = canonical_domain_restriction_mode(mode)
    if mode is None:
        return None, "sharing_setting_unusable:sharing_domain_restriction_mode"
    if mode != "allowList":
        return False, None
    count, gap = _consistent_setting(rows, "allowed_domain_count")
    if gap:
        return None, gap
    if type(count) is not int or count < 0:
        return None, "sharing_setting_unusable:allowed_domain_count"
    return count > 0, None


def _newer_link_scope_gap(settings: Mapping[str, Any]) -> str | None:
    """Why a compliant older default link type is no pass: a newer scope disagrees with it or cannot be read."""
    if any(settings.get(setting) not in (None, "not_set", "specific_people") for setting in _NEWER_LINK_SCOPES):
        return "sharing_settings_disagree:default_sharing_link_type"
    if any(setting in settings.get("unrecognised", {}) for setting in _NEWER_LINK_SCOPES):
        return "sharing_setting_unusable:default_sharing_link_type"
    return None


# --- OneDrive: one graded tenant-level finding -----------------------------------------------------

SITE_EVIDENCE_LIMIT = 50


def onedrive_capability(settings: Mapping[str, Any]) -> tuple[str | None, str]:
    """The OneDrive sharing capability and where it came from.

    OneDrive has its own setting (``OneDriveSharingCapability``) that can only be as permissive as
    SharePoint's. Graph returns SharePoint's value alone, which OneDrive inherits unless set stricter; the
    ``sharepoint_admin`` collector reads OneDrive's own.
    """
    if settings.get("onedrive_sharing_capability"):
        return settings["onedrive_sharing_capability"], "onedrive_setting"
    if settings.get("sharing_capability"):
        return settings["sharing_capability"], "sharepoint_setting_inherited"
    return None, "not_read"


def grade_onedrive_sharing(capability: str | None, *, anyone_sites: int, known_sites: int) -> str | None:
    """Severity of tenant-level OneDrive external sharing, or ``None`` when it needs no finding.

    Anyone links are ``high``; new and existing guests are ``low``; existing guests only and sharing
    off need no finding. With a site inventory, anyone links on fewer than half of the personal sites
    are ``medium``. A site inventory in which every site only repeats the tenant value always shows
    all of them, so it never softens the grade.
    """
    rank = capability_rank(capability)
    if rank is None or rank < 2:
        return None
    if rank == 2:
        return "low"
    if known_sites and anyone_sites * 2 < known_sites:
        return "medium"
    return "high"


# --- SharePoint: the settings behind a sharing link ------------------------------------------------


def grade_anyone_links(settings: Mapping[str, Any]) -> tuple[str | None, list[str], list[str]]:
    """Severity, observed mitigations and unread settings for anyone links.

    ``None`` unless anyone links are on. ``high`` by default; ``medium`` only when the links are known
    to expire within ``ANONYMOUS_LINK_EXPIRY_LIMIT_DAYS`` days and both file and folder links are
    known to be view-only. A setting that was not read is never assumed to mitigate.
    """
    if settings.get("sharing_capability") != CAPABILITY_ANYONE:
        return None, [], []
    expiry = settings.get("anonymous_link_expiry_days")
    file_type = settings.get("file_anonymous_link_type")
    folder_type = settings.get("folder_anonymous_link_type")
    not_read = [
        name
        for name, value in (
            ("anonymous_link_expiry_days", expiry),
            ("file_anonymous_link_type", file_type),
            ("folder_anonymous_link_type", folder_type),
        )
        if value is None
    ]
    mitigations: list[str] = []
    if isinstance(expiry, int) and 0 < expiry <= ANONYMOUS_LINK_EXPIRY_LIMIT_DAYS:
        mitigations.append(f"anonymous links expire within {expiry} days")
    if file_type == "view" and folder_type == "view":
        mitigations.append("anonymous links are view-only")
    return ("medium" if len(mitigations) == 2 else "high"), mitigations, not_read


# Frameworks whose controls the SharePoint rules map to, and whether each is breached by a finding.
_CIS = "cis_m365_v7"
_CIS_V8 = "cis_m365_v8"
_SCUBA = "cisa_scuba"
_CE = "cyber_essentials"


def grade_external_sharing(settings: Mapping[str, Any]) -> dict[str, Any] | None:
    """The external sharing capability graded against what each benchmark allows, or ``None``.

    CIS v7 7.2.3 and v8 7.2.2 allow new and existing guests, so only anyone links breach them. ScubaGear's
    MS.SHAREPOINT.1.1v1 passes only for existing guests or sharing off, so new and existing guests
    already breach it. Anyone links are ``high`` (``medium`` when the anonymous-link settings were read
    and mitigate); new and existing guests are ``low`` and breach SCuBA only. For Cyber Essentials (users are
    authenticated before access: ``ce.sc.user_authentication``, supporting evidence) only anyone links are anonymous
    access; an authenticated guest is not.
    """
    rank = capability_rank(settings.get("sharing_capability"))
    if rank is None or rank < 2:
        return None
    if rank == 3:
        severity, mitigations, not_read = grade_anyone_links(settings)
        return {
            "severity": severity,
            "scope": "anyone_links",
            "breaches": {_CIS: True, _CIS_V8: True, _SCUBA: True, _CE: True},
            "mitigations": mitigations,
            "not_read": not_read,
        }
    return {
        "severity": "low",
        "scope": "new_and_existing_guests",
        "breaches": {_CIS: False, _CIS_V8: False, _SCUBA: True, _CE: False},
        "mitigations": [],
        "not_read": [],
    }


def grade_domain_restriction(settings: Mapping[str, Any]) -> dict[str, Any] | None:
    """External sharing that is not limited to an allow list of domains, or ``None``.

    ScubaGear's MS.SHAREPOINT.1.3v1 passes only with an allow list (sharing off is not applicable), so
    a block list breaches it. CIS 7.2.6 accepts an allow list or a block list, so only no list at all
    breaches CIS. No list is ``medium`` (``low`` when only existing guests may be shared with); a block
    list is ``low``.
    """
    rank = capability_rank(settings.get("sharing_capability"))
    mode = settings.get("sharing_domain_restriction_mode")
    if rank is None or rank < 1 or mode not in {"none", "blockList"}:
        return None
    if mode == "blockList":
        return {"severity": "low", "breaches": {_CIS: False, _SCUBA: True}}
    return {"severity": "low" if rank == 1 else "medium", "breaches": {_CIS: True, _SCUBA: True}}


def grade_default_link_type(settings: Mapping[str, Any]) -> dict[str, Any] | None:
    """A default sharing link that is not for specific people, or ``None``.

    CIS 7.2.7 and SCuBA MS.SHAREPOINT.2.1v1 both need ``Direct`` (specific people). An anyone link is
    ``high``; an organisation-wide link, or ``None`` (no default set), is ``low``. Unread is unknown.
    """
    link_type = settings.get("default_sharing_link_type")
    if link_type == "anonymous":
        severity = "high"
    elif link_type in {"internal", "none"}:
        severity = "low"
    else:
        return None
    return {"severity": severity, "breaches": {_CIS: True, _SCUBA: True}}


# --- Teams federation ------------------------------------------------------------------------------

FEDERATION_OPEN = "open"
FEDERATION_ALLOW_LIST = "allow_list"
FEDERATION_UNKNOWN = "unknown"

_ALLOW_LIST_KEYS = ("alloweddomain", "alloweddomains", "domains", "domain", "alloweddomainsasalist")
_ALL_KNOWN_DOMAINS = "allowallknowndomains"


def _entries(value: Any) -> list[Any] | None:
    if isinstance(value, (list, tuple)):
        return [item for item in value if item not in (None, "")]
    return None


def _is_domain_entry(entry: Any) -> bool:
    if isinstance(entry, Mapping):
        domains = [value for key, value in entry.items() if isinstance(key, str) and key.casefold() == "domain"]
        entry = domains[0] if len(domains) == 1 else None
    if not isinstance(entry, str):
        return False
    text = entry.strip()
    if text.casefold().startswith("domain="):
        text = text[7:].strip()
    domain = dns_name(text.removeprefix("*."))
    return domain is not None and domain != _ALL_KNOWN_DOMAINS


def federation_allow_list(value: Any) -> tuple[str, int]:
    """State of ``AllowedDomains`` and the number of domains in it.

    The Teams module returns ``AllowAllKnownDomains`` (federation with every domain) or an allow list
    object. ``open`` means no allow list restricts federation; ``allow_list`` means one does (an allow
    list object with no domains is still an allow list: it allows federation with none); ``unknown``
    means the field was not collected, is empty, or has a shape this tool does not recognise.
    """
    if isinstance(value, str):
        text = value.strip()
        if text.casefold() == _ALL_KNOWN_DOMAINS:
            return FEDERATION_OPEN, 0
        listed = [item for item in re.split(r"[\s,;]+", text) if item]
    else:
        listed = _entries(value)
    if listed is not None:
        # Some replay exports use a string or a bare list for the domain names.
        return (FEDERATION_ALLOW_LIST, len(listed)) if listed and all(map(_is_domain_entry, listed)) else (FEDERATION_UNKNOWN, 0)
    if isinstance(value, Mapping):
        if not value:
            return FEDERATION_OPEN, 0
        for name, item in value.items():
            if _key(name) in _ALLOW_LIST_KEYS:
                entries = _entries(item)
                if entries is None and isinstance(item, str) and item.strip():
                    entries = [item]
                if entries is not None and all(map(_is_domain_entry, entries)):
                    # An allow list object with no domains allows federation with none: it is not open.
                    return FEDERATION_ALLOW_LIST, len(entries)
    return FEDERATION_UNKNOWN, 0


def federation_block_count(value: Any) -> int | None:
    """Number of blocked federation domains; ``None`` when ``BlockedDomains`` was not collected."""
    if value is None:
        return None
    listed = _entries(value)
    if listed is not None:
        return len(listed)
    if isinstance(value, str):
        return len([item for item in re.split(r"[\s,;]+", value) if item])
    if isinstance(value, Mapping):
        for name, item in value.items():
            entries = _entries(item)
            if _key(name) in {"blockeddomain", "blockeddomains", "domains", "domain"} and entries is not None:
                return len(entries)
        return 0 if not value else None
    return None
