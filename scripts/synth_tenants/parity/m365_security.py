"""Parity section builders and views for the Security Suite (Defender and Purview) sections (slice E2).

Same contract as ``m365_exo``: sections hold the rows the value rules read; ``sample_view`` renders the
``exchange_policy`` operations of an offline sample and ``export_view`` the ProviderSettingsExport keys. Operation names
are the adapters' (``scuba_adapters_defender``); a test pins this table to them, so a contract change cannot drift.
Nothing is imported from ``auditex``, so the generator stays free of the product's network-side dependencies.

Licence facts follow the collectors. With no Defender for Office 365 licence the two Defender reads are refused, so
``atp_policy_for_o365`` and ``atp_policy_rules`` are absent from the model, not empty. With no DLP licence the DLP reads
are skipped and both DLP lists are empty.
"""
from __future__ import annotations

import copy
from typing import Any

from .draw import Draw
from .m365_exo import (
    LEDGER_SECURITY,
    draw_rows,
    droppable,
    envelope,
    object_rows,
    tenant_domains,
    with_run_fields,
)
from .model import REGISTRY, BuildContext
from .mutators import MISSING

PROVIDER = "m365"
OPERATIONS = {
    "protection_policy_rules": "eopProtectionPolicyRules", "atp_policy_rules": "atpProtectionPolicyRules",
    "built_in_protection_rules": "atpBuiltInProtectionRules", "atp_policy_for_o365": "atpPolicyForO365",
    "anti_malware_policies": "malwareFilterPolicy", "anti_malware_rules": "malwareFilterRules",
    "safe_attachment_policies": "safeAttachmentPolicies", "safe_attachment_rules": "safeAttachmentRules",
    "anti_phish_policies": "antiPhishPolicies", "anti_phish_rules": "antiPhishRules",
    "hosted_content_filter_policies": "hostedContentFilterPolicies",
    "hosted_content_filter_rules": "hostedContentFilterRules", "safe_links_policies": "safeLinksPolicies",
    "safe_links_rules": "safeLinksRules", "conn_filter": "hostedConnectionFilterPolicy",
    "admin_audit_log_config": "adminAuditLogConfig", "protection_alerts": "protectionAlerts",
    "dlp_compliance_policies": "dlpCompliancePolicies", "dlp_compliance_rules": "dlpComplianceRules",
}
ROW_SECTIONS = tuple(OPERATIONS)
LICENCE_SECTIONS = ("defender_license", "defender_dlp_license")
SECURITY_SECTIONS = (*ROW_SECTIONS, *LICENCE_SECTIONS)
DEFENDER_ONLY = ("atp_policy_for_o365", "atp_policy_rules")  # refused without a Defender for Office 365 licence
DLP_LICENSE_OPERATION = "dlpLicense"
SECURITY_COMMANDS = (
    "Get-AcceptedDomain", "Get-EOPProtectionPolicyRule", "Get-ATPProtectionPolicyRule", "Get-ATPBuiltInProtectionRule",
    "Get-ATPPolicyForO365", "Get-MalwareFilterPolicy", "Get-MalwareFilterRule", "Get-SafeAttachmentPolicy",
    "Get-SafeAttachmentRule", "Get-AntiPhishPolicy", "Get-AntiPhishRule", "Get-HostedContentFilterPolicy",
    "Get-HostedContentFilterRule", "Get-SafeLinksPolicy", "Get-SafeLinksRule", "Get-HostedConnectionFilterPolicy",
    "Get-AdminAuditLogConfig", "Get-ProtectionAlert", "Get-DlpCompliancePolicy", "Get-DlpComplianceRule",
)
REQUIRED_ALERTS = (
    "Suspicious email sending patterns detected", "Suspicious connector activity", "Suspicious Email Forwarding Activity",
    "Messages have been delayed", "Tenant restricted from sending unprovisioned email", "Tenant restricted from sending email",
    "A potentially malicious URL click was detected",
)
_NO_SCOPE = {
    "SentTo": None, "SentToMemberOf": None, "RecipientDomainIs": None,
    "ExceptIfSentTo": None, "ExceptIfSentToMemberOf": None, "ExceptIfRecipientDomainIs": None,
}
_FILE_TYPES = ["ace", "ani", "apk", "app", "appx", "arj", "bat", "cab", "cmd", "com", "deb", "dex", "dll", "docm", "elf",
               "exe", "hta", "img", "iso", "jar", "jnlp", "kext", "lha", "lib", "library", "lnk", "lzh", "macho", "msc",
               "msi", "msix", "msp", "mst", "pif", "ppa", "ppam", "reg", "rev", "scf", "scr", "sct", "sys", "uif", "vb",
               "vbe", "vbs", "vxd", "wsc", "wsf", "wsh", "xll", "xz", "z"]
_SENSITIVE = "Credit Card Number U.S. Social Security Number (SSN) U.S. Individual Taxpayer Identification Number (ITIN)"


def _flag(ctx: BuildContext, key: str) -> bool:
    """A licence fact. Only a boolean is kept: the sample derives the fact from collector operations, which cannot hold
    a null or a number, so a junk draw would give the two views different tenants."""
    drawn = ctx.pick("", True)
    flag = drawn if isinstance(drawn, bool) else True
    ctx.shared[key] = flag
    return flag


def _defender_license(ctx: BuildContext) -> Any:
    return _flag(ctx, "ss.defender")


def _dlp_license(ctx: BuildContext) -> Any:
    return _flag(ctx, "ss.dlp")


def _defender_gate(build):
    """Build a section that exists only with a Defender for Office 365 licence."""

    def builder(ctx: BuildContext) -> Any:
        return build(ctx) if ctx.shared.get("ss.defender", True) else MISSING

    return builder


def _dlp_gate(build):
    def builder(ctx: BuildContext) -> Any:
        return build(ctx) if ctx.shared.get("ss.dlp", True) else []

    return builder


def _rows(*rows: dict[str, Any]):
    def builder(ctx: BuildContext) -> Any:
        return draw_rows(ctx, [copy.deepcopy(r) for r in rows])

    return builder


def _preset(identity: str, state: str, **extra: Any) -> dict[str, Any]:
    return {"Identity": identity, "State": state, **_NO_SCOPE, **extra}


# The policy each preset tier's rule names, per policy section (EOP rule: 1 to 3; Defender rule: 4 and 5). Turning a
# preset on creates its policies, so a tenant with a preset rule also lists one policy of that tier in each section;
# without them the rules read the rule as tied to nothing (data_unusable_preset_topology), a state no tenant has.
PRESET_POLICIES = {"hosted_content_filter_policies": ("HostedContentFilterPolicy", 1, "eop"),
                   "anti_phish_policies": ("AntiPhishPolicy", 2, "eop"),
                   "anti_malware_policies": ("MalwareFilterPolicy", 3, "eop"),
                   "safe_attachment_policies": ("SafeAttachmentPolicy", 4, "atp"),
                   "safe_links_policies": ("SafeLinksPolicy", 5, "atp")}


def _presets(ctx: BuildContext) -> dict[str, list[tuple[str, str]]]:
    """The preset tiers turned on (tier, rule state) for the EOP and Defender rules, drawn once per tenant."""
    held = ctx.shared.get("ss.presets")
    if held is None:
        eop = [(label, state) for label, state in (("Standard", "Enabled"), ("Strict", "Disabled")) if ctx.rng.random() < 0.5]
        atp = [("Standard", "Enabled")] if ctx.rng.random() < 0.5 else []
        held = ctx.shared["ss.presets"] = {"eop": eop, "atp": atp}
    return held


def _preset_name(label: str, number: int) -> str:
    return f"{label} Preset Security Policy{number}"


def _with_presets(section: str, rows: list[dict[str, Any]], ctx: BuildContext) -> list[dict[str, Any]]:
    """``rows`` plus one policy per preset tier this section's rule kind has, cloned from the first row."""
    link, number, kind = PRESET_POLICIES[section]
    out = list(rows)
    for label, _state in _presets(ctx)[kind] if ctx.shared.get("ss.defender", True) or kind == "eop" else []:
        row = copy.deepcopy(rows[0])
        name = _preset_name(label, number)
        row.update({"Identity": name, **({"Name": name} if "Name" in row else {}),
                    **({"IsDefault": False} if "IsDefault" in row else {}),
                    **({"RecommendedPolicyType": label} if "RecommendedPolicyType" in row else {})})
        out.append(row)
    return out


def _protection_rules(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    rows = [_preset(f"{label} Preset Security Policy", state, **{
        **{link: _preset_name(label, number) for link, number, kind in PRESET_POLICIES.values() if kind == "eop"},
        "RecipientDomainIs": domains[:-1] if state == "Enabled" else None,
    }) for label, state in _presets(ctx)["eop"]]
    return draw_rows(ctx, rows)


def _atp_rules(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    rows = [_preset(f"{label} Preset Security Policy", state, **{
        **{link: _preset_name(label, number) for link, number, kind in PRESET_POLICIES.values() if kind == "atp"},
        "RecipientDomainIs": domains[:-1]}) for label, state in _presets(ctx)["atp"]]
    drawn = draw_rows(ctx, rows)
    presets = _presets(ctx)["atp"]
    if (isinstance(drawn, list) and ctx.drawer.mix.boundary > 0 and all(label != "Strict" for label, _ in presets)
            and ctx.rng.random() < STRICT_SHARE):
        # F1 coverage: the Strict preset turned on for every recipient (its Defender rule covering every accepted
        # domain). The Defender policy sections are built after this one, so they list the Strict policies too.
        presets.append(("Strict", "Enabled"))
        drawn.append(_preset("Strict Preset Security Policy", "Enabled", **{
            **{link: _preset_name("Strict", number) for link, number, kind in PRESET_POLICIES.values() if kind == "atp"},
            "RecipientDomainIs": list(domains)}))
        ctx.drawer.draws.append(Draw(ctx.section, "", "boundary", "strict_preset"))
    return drawn


STRICT_SHARE = 0.5


def _policies(section: str, *rows: dict[str, Any]):
    def builder(ctx: BuildContext) -> Any:
        drawn = draw_rows(ctx, _with_presets(section, [copy.deepcopy(r) for r in rows], ctx))
        return _hold_policies(section, drawn, ctx) if section in CUSTOM_KINDS else drawn

    return builder


# Custom policies with their rules (F1 coverage): an admin-made policy of a kind and the rule that applies it, the shapes
# the custom branches of the cascades read. Drawn where the rule section takes boundary draws (never for a clean
# tenant), after every other draw of the section; the policy section is built first and keeps its own draws, and the
# custom policies are appended to its rows (``ctx.shared`` holds them), so no other value moves. Shapes, each one
# Exchange returns: one enabled rule that covers every accepted domain; a partly scoped rule (named recipients) only;
# a partly scoped rule first and a covering one after it; two covering custom rules; and a rule naming a policy the
# policy read does not list (a policy and its rule made or removed between the two reads).
CUSTOM_SHARE = 1.0
CUSTOM_SHAPES = ("covers", "covers", "partial", "partial", "partial_then_covers", "two_covering", "two_covering", "unlisted",
                 "unlisted")
# policy section -> (rule section, the rule's link field, compliant fields, non-compliant fields)
CUSTOM_KINDS: dict[str, tuple[str, str, dict[str, Any], dict[str, Any]]] = {
    "anti_malware_policies": ("anti_malware_rules", "MalwareFilterPolicy",
                              {"EnableFileFilter": True, "FileTypes": _FILE_TYPES, "ZapEnabled": True},
                              {"EnableFileFilter": False, "FileTypes": ["exe", "cmd", "vbe"], "ZapEnabled": False}),
    "safe_attachment_policies": ("safe_attachment_rules", "SafeAttachmentPolicy", {"Action": "Block"}, {"Action": "Allow"}),
    "hosted_content_filter_policies": ("hosted_content_filter_rules", "HostedContentFilterPolicy",
                                       {"SpamAction": "Quarantine", "HighConfidenceSpamAction": "Quarantine",
                                        "PhishSpamAction": "Quarantine", "HighConfidencePhishAction": "Quarantine",
                                        "AllowedSenderDomains": []},
                                       {"SpamAction": "AddXHeader", "HighConfidenceSpamAction": "MoveToJmf",
                                        "PhishSpamAction": "Quarantine", "HighConfidencePhishAction": "Quarantine",
                                        "AllowedSenderDomains": ["partner.example"]}),
    "anti_phish_policies": ("anti_phish_rules", "AntiPhishPolicy",
                            {"Enabled": True, "EnableOrganizationDomainsProtection": True,
                             "TargetedDomainProtectionAction": "Quarantine", "EnableFirstContactSafetyTips": True,
                             "EnableSimilarUsersSafetyTips": True, "EnableSimilarDomainsSafetyTips": True,
                             "EnableUnusualCharactersSafetyTips": True},
                            {"Enabled": True, "EnableOrganizationDomainsProtection": False,
                             "TargetedDomainProtectionAction": "NoAction", "EnableFirstContactSafetyTips": False,
                             "EnableSimilarUsersSafetyTips": False, "EnableSimilarDomainsSafetyTips": False,
                             "EnableUnusualCharactersSafetyTips": False}),
    "safe_links_policies": ("safe_links_rules", "SafeLinksPolicy",
                            {"EnableSafeLinksForEmail": True, "EnableSafeLinksForTeams": True,
                             "EnableSafeLinksForOffice": True, "EnableForInternalSenders": True, "ScanUrls": True,
                             "DeliverMessageAfterScan": True, "TrackClicks": True},
                            {"EnableSafeLinksForEmail": False, "EnableSafeLinksForTeams": False,
                             "EnableSafeLinksForOffice": False, "EnableForInternalSenders": False, "ScanUrls": False,
                             "DeliverMessageAfterScan": False, "TrackClicks": False}),
}
CUSTOM_RULES = {rule: policy for policy, (rule, *_rest) in CUSTOM_KINDS.items()}


def _held(build):
    """A builder whose drawn rows a later section's draw may extend (``ctx.shared['ss.rows.<section>']``)."""

    def builder(ctx: BuildContext) -> Any:
        return _hold_policies(ctx.section, build(ctx), ctx)

    return builder


# The built-in protection rule with an exclusion beside a partly scoped custom rule (F1 coverage): an admin who
# excludes the recipients a custom policy covers from the built-in policy, so that rule may cover them.
BUILTIN_EXCLUSION_SHARE = 0.6


def _hold_policies(section: str, drawn: Any, ctx: BuildContext) -> Any:
    """Keep the policy section's drawn rows where its rule section can add the custom policies of its draw."""
    ctx.shared[f"ss.rows.{section}"] = drawn
    return drawn


def _custom_policy(ctx: BuildContext, section: str, rows: list[Any], name: str) -> None:
    _, _, good, bad = CUSTOM_KINDS[section]
    base = next((row for row in rows if isinstance(row, dict)), {})
    row = {key: copy.deepcopy(value) for key, value in base.items()
           if key not in ("Identity", "Name", "IsDefault", "RecommendedPolicyType")}
    row.update({"Identity": name, **({"Name": name} if "Name" in base else {}),
                **({"IsDefault": False} if "IsDefault" in base else {}),
                **({"RecommendedPolicyType": "Custom"} if "RecommendedPolicyType" in base else {}),
                **copy.deepcopy(good if ctx.rng.random() < 0.5 else bad)})
    rows.append(row)


def _custom_rule(name: str, link: str, policy: str, priority: int, scope: dict[str, Any]) -> dict[str, Any]:
    return {"Name": name, "Identity": name, "State": "Enabled", "Priority": priority, link: policy,
            "SentTo": None, "SentToMemberOf": None, "RecipientDomainIs": None, **_NO_SCOPE_EXCEPT, **scope}


_NO_SCOPE_EXCEPT = {"ExceptIfSentTo": None, "ExceptIfSentToMemberOf": None, "ExceptIfRecipientDomainIs": None}


def _custom_rules(section: str):
    """A custom rule section: its drawn rows (none by default) plus the rules of the custom draw (``CUSTOM_SHARE``)."""
    policy_section = CUSTOM_RULES[section]

    def builder(ctx: BuildContext) -> Any:
        drawn = draw_rows(ctx, [])
        policies = ctx.shared.get(f"ss.rows.{policy_section}")
        if (not isinstance(drawn, list) or not isinstance(policies, list) or ctx.drawer.mix.boundary <= 0
                or ctx.rng.random() >= CUSTOM_SHARE):
            return drawn
        rng = ctx.rng
        _, link, _, _ = CUSTOM_KINDS[policy_section]
        shape = rng.choice(CUSTOM_SHAPES)
        names = [f"Custom {policy_section.split('_policies')[0]} {n}"
                 for n in range(1, 3 if shape in ("partial_then_covers", "two_covering") else 2)]
        for name in names:
            _custom_policy(ctx, policy_section, policies, name)
        domains = list(tenant_domains(ctx))
        covers = {"RecipientDomainIs": domains}
        partial = {"SentTo": [f"finance{rng.randrange(1, 9)}@{domains[0]}"]}
        if shape == "partial_then_covers":
            rules = [(names[0], partial), (names[1], covers)]
        elif shape == "two_covering":
            rules = [(names[0], covers), (names[1], covers)]
        else:
            first = names[0] + " (new)" if shape == "unlisted" else names[0]
            rules = [(first, partial if shape == "partial" else covers)]
        for priority, (policy, scope) in enumerate(rules):
            drawn.append(_custom_rule(f"Rule for {policy}", link, policy, priority, scope))
        builtin = ctx.shared.get("ss.rows.built_in_protection_rules")
        if (shape == "partial" and section in ("safe_attachment_rules", "safe_links_rules") and isinstance(builtin, list)
                and rng.random() < BUILTIN_EXCLUSION_SHARE):
            for row in builtin:
                if isinstance(row, dict):
                    row["ExceptIfSentTo"] = list(partial["SentTo"])
        ctx.drawer.draws.append(Draw(section, "", "boundary", f"custom_{shape}"))
        return drawn

    return builder


def _anti_phish(ctx: BuildContext) -> Any:
    name = "Office365 AntiPhish Default (Default)"
    row = {
        "Identity": name, "Name": name, "IsDefault": True, "Enabled": True,
        "EnableTargetedUserProtection": False, "TargetedUserProtectionAction": "NoAction",
        "EnableOrganizationDomainsProtection": True, "TargetedDomainProtectionAction": "Quarantine",
        "EnableTargetedDomainsProtection": False, "TargetedDomainsToProtect": [],
        "EnableFirstContactSafetyTips": True, "EnableSimilarUsersSafetyTips": True,
        "EnableSimilarDomainsSafetyTips": True, "EnableUnusualCharactersSafetyTips": True,
        "EnableViaTag": True, "EnableUnauthenticatedSender": True,
    }
    return _hold_policies("anti_phish_policies", draw_rows(ctx, _with_presets("anti_phish_policies", [row], ctx)), ctx)


def _hosted_content(ctx: BuildContext) -> Any:
    row = {
        "Identity": "Default", "IsDefault": True, "RecommendedPolicyType": "Custom", "SpamAction": "MoveToJmf",
        "HighConfidenceSpamAction": "Quarantine", "PhishSpamAction": "Quarantine", "HighConfidencePhishAction": "Quarantine",
        "AllowedSenderDomains": [],
    }
    return _hold_policies("hosted_content_filter_policies",
                          draw_rows(ctx, _with_presets("hosted_content_filter_policies", [row], ctx)), ctx)


def _safe_links(ctx: BuildContext) -> Any:
    row = {
        "Identity": "Built-In Protection Policy", "EnableSafeLinksForEmail": True, "EnableSafeLinksForTeams": True,
        "EnableSafeLinksForOffice": True, "EnableForInternalSenders": True, "ScanUrls": True,
        "DeliverMessageAfterScan": True, "TrackClicks": True,
    }
    return _hold_policies("safe_links_policies", draw_rows(ctx, _with_presets("safe_links_policies", [row], ctx)), ctx)


def _dlp_policies(ctx: BuildContext) -> Any:
    row = {
        "Name": "Baseline DLP", "Enabled": True, "Mode": "Enable",
        "Workload": "Exchange, SharePoint, OneDriveForBusiness, Teams, EndpointDevices",
        "ExchangeLocation": ["All"], "SharePointLocation": ["All"], "OneDriveLocation": ["All"],
        "TeamsLocation": ["All"], "EndpointDlpLocation": ["All"],
    }
    return draw_rows(ctx, [row])


def _dlp_rules(ctx: BuildContext) -> Any:
    row = {
        "Name": "Block sensitive data", "ParentPolicyName": "Baseline DLP", "Disabled": False, "IsAdvancedRule": True,
        "AdvancedRule": _SENSITIVE, "ContentContainsSensitiveInformation": None, "BlockAccess": True,
        "BlockAccessScope": "All", "NotifyUser": ["SiteAdmin", "LastModifier"], "NotifyUserType": "NotSet",
    }
    drawn = draw_rows(ctx, [row])
    if (isinstance(drawn, list) and drawn and isinstance(drawn[0], dict) and ctx.drawer.mix.boundary > 0
            and ctx.rng.random() < DLP_VARIANT_SHARE and isinstance(drawn[0].get("Name"), str)
            and isinstance(drawn[0].get("BlockAccess"), bool)):
        # Only on a rule as Get-DlpComplianceRule writes it (a named rule, a boolean flag): a variant on a mangled row
        # makes ScubaGear drop the SS 3.4 test row, a shape no export holds.
        # F1 coverage: a full-protection rule that does not block for everyone or notifies nobody, as an admin sets it.
        variant = ctx.rng.choice(DLP_VARIANTS)
        drawn[0] = {**drawn[0], **copy.deepcopy(variant)}
        ctx.drawer.draws.append(Draw(ctx.section, "[]", "boundary", "dlp_rule_variant"))
    return drawn


DLP_VARIANT_SHARE = 0.5
DLP_VARIANTS = ({"BlockAccess": False}, {"BlockAccessScope": "PerUser"}, {"BlockAccessScope": "PerAnonymousUser"},
                {"NotifyUser": []})


def _alerts(ctx: BuildContext) -> Any:
    rows = [{"Name": name, "Disabled": False} for name in REQUIRED_ALERTS]
    rows.append({"Name": "Creation of forwarding/redirect rule", "Disabled": ctx.rng.random() < 0.3})
    return draw_rows(ctx, rows)


_BUILDERS = {
    "defender_license": _defender_license,
    "defender_dlp_license": _dlp_license,
    "protection_policy_rules": _protection_rules,
    "atp_policy_rules": _defender_gate(_atp_rules),
    "built_in_protection_rules": _held(_rows({"Identity": "ATP Built-In Protection Rule", **{
        k: None for k in ("ExceptIfSentTo", "ExceptIfSentToMemberOf", "ExceptIfRecipientDomainIs")}})),
    "atp_policy_for_o365": _defender_gate(_rows({"Identity": "Default", "EnableATPForSPOTeamsODB": True})),
    "anti_malware_policies": _policies("anti_malware_policies", {"Identity": "Default", "EnableFileFilter": True,
                                                                 "FileTypes": _FILE_TYPES, "ZapEnabled": True}),
    "anti_malware_rules": _custom_rules("anti_malware_rules"),
    "safe_attachment_policies": _policies("safe_attachment_policies", {"Identity": "Built-In Protection Policy", "Action": "Block"}),
    "safe_attachment_rules": _custom_rules("safe_attachment_rules"),
    "anti_phish_policies": _anti_phish,
    "anti_phish_rules": _custom_rules("anti_phish_rules"),
    "hosted_content_filter_policies": _hosted_content,
    "hosted_content_filter_rules": _custom_rules("hosted_content_filter_rules"),
    "safe_links_policies": _safe_links,
    "safe_links_rules": _custom_rules("safe_links_rules"),
    "conn_filter": _rows({"Name": "Default", "IPAllowList": [], "EnableSafeList": False}),
    "admin_audit_log_config": _rows({"Identity": "Admin Audit Log Settings", "UnifiedAuditLogIngestionEnabled": True}),
    "protection_alerts": _alerts,
    "dlp_compliance_policies": _dlp_gate(_dlp_policies),
    "dlp_compliance_rules": _dlp_gate(_dlp_rules),
}
# Licence flags first (they gate the sections after them), then the sections in a stable order.
for _order, _section in enumerate(("defender_license", "defender_dlp_license", *sorted(set(_BUILDERS) - set(LICENCE_SECTIONS))), start=50):
    REGISTRY.register(PROVIDER, _section, droppable(_section, _BUILDERS[_section]), order=_order)


def sample_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The ``exchange_policy`` operations for the Security Suite sections, with the licence refusals the collector writes."""
    policy: dict[str, Any] = {}
    for section in ROW_SECTIONS:
        if section in sections:
            policy[OPERATIONS[section]] = envelope(with_run_fields(section, sections[section]))
    refused = {"value": [], "status": "failed", "error_class": "license_required", "item_count": 0,
               "error": "The command is not available for this licence."}
    if sections.get("defender_license") is False:
        for name in ("atpPolicyForO365", "atpProtectionPolicyRules"):
            policy[name] = copy.deepcopy(refused)
    if "defender_dlp_license" in sections:
        flag = sections["defender_dlp_license"]
        policy[DLP_LICENSE_OPERATION] = envelope([{"Count": 0 if flag is False else 1}])
        if flag is False:
            for name in ("dlpCompliancePolicies", "dlpComplianceRules"):
                policy[name] = copy.deepcopy(refused)
    return {"exchange_policy": policy} if policy else {}


def export_only(sections: dict[str, Any]) -> list[str]:
    """Row sections whose value no Security Suite cmdlet returns (anything but a list of objects): export only.

    The Defender licence is not a read of its own: the sample derives it from the two Defender operations, so when one
    of them cannot be written the licence cannot be derived either and only the export holds it."""
    held = [s for s in ROW_SECTIONS if s in sections and not object_rows(sections[s])]
    if sections.get("defender_license") is True and any(s in held for s in DEFENDER_ONLY):
        held.append("defender_license")
    return sorted(held)


def export_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The ProviderSettingsExport keys for the Security Suite sections, with the Security Suite command ledger."""
    view = {s: copy.deepcopy(sections[s]) for s in SECURITY_SECTIONS if s in sections}
    if view:
        view[f"{LEDGER_SECURITY}_successful_commands"] = list(SECURITY_COMMANDS)
        view[f"{LEDGER_SECURITY}_unsuccessful_commands"] = []
    return view
