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

from .m365_exo import LEDGER_SECURITY, draw_rows, envelope, tenant_domains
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


def _protection_rules(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    rows: list[dict[str, Any]] = []
    for label, state in (("Standard", "Enabled"), ("Strict", "Disabled")):
        if ctx.rng.random() < 0.5:
            rows.append(_preset(f"{label} Preset Security Policy", state, **{
                "HostedContentFilterPolicy": f"{label} Preset Security Policy1",
                "AntiPhishPolicy": f"{label} Preset Security Policy2",
                "MalwareFilterPolicy": f"{label} Preset Security Policy3",
                "RecipientDomainIs": domains[:-1] if state == "Enabled" else None,
            }))
    return draw_rows(ctx, rows)


def _atp_rules(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    rows = [_preset("Standard Preset Security Policy", "Enabled", RecipientDomainIs=domains[:-1])] if ctx.rng.random() < 0.5 else []
    return draw_rows(ctx, rows)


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
    return draw_rows(ctx, [row])


def _hosted_content(ctx: BuildContext) -> Any:
    row = {
        "Identity": "Default", "IsDefault": True, "RecommendedPolicyType": "Custom", "SpamAction": "MoveToJmf",
        "HighConfidenceSpamAction": "Quarantine", "PhishSpamAction": "Quarantine", "HighConfidencePhishAction": "Quarantine",
        "AllowedSenderDomains": [],
    }
    return draw_rows(ctx, [row])


def _safe_links(ctx: BuildContext) -> Any:
    row = {
        "Identity": "Built-In Protection Policy", "EnableSafeLinksForEmail": True, "EnableSafeLinksForTeams": True,
        "EnableSafeLinksForOffice": True, "EnableForInternalSenders": True, "ScanUrls": True,
        "DeliverMessageAfterScan": True, "TrackClicks": True,
    }
    return draw_rows(ctx, [row])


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
    return draw_rows(ctx, [row])


def _alerts(ctx: BuildContext) -> Any:
    rows = [{"Name": name, "Disabled": False} for name in REQUIRED_ALERTS]
    rows.append({"Name": "Creation of forwarding/redirect rule", "Disabled": ctx.rng.random() < 0.3})
    return draw_rows(ctx, rows)


_BUILDERS = {
    "defender_license": _defender_license,
    "defender_dlp_license": _dlp_license,
    "protection_policy_rules": _protection_rules,
    "atp_policy_rules": _defender_gate(_atp_rules),
    "built_in_protection_rules": _rows({"Identity": "ATP Built-In Protection Rule", **{
        k: None for k in ("ExceptIfSentTo", "ExceptIfSentToMemberOf", "ExceptIfRecipientDomainIs")}}),
    "atp_policy_for_o365": _defender_gate(_rows({"Identity": "Default", "EnableATPForSPOTeamsODB": True})),
    "anti_malware_policies": _rows({"Identity": "Default", "EnableFileFilter": True, "FileTypes": _FILE_TYPES, "ZapEnabled": True}),
    "anti_malware_rules": _rows(),
    "safe_attachment_policies": _rows({"Identity": "Built-In Protection Policy", "Action": "Block"}),
    "safe_attachment_rules": _rows(),
    "anti_phish_policies": _anti_phish,
    "anti_phish_rules": _rows(),
    "hosted_content_filter_policies": _hosted_content,
    "hosted_content_filter_rules": _rows(),
    "safe_links_policies": _safe_links,
    "safe_links_rules": _rows(),
    "conn_filter": _rows({"Name": "Default", "IPAllowList": [], "EnableSafeList": False}),
    "admin_audit_log_config": _rows({"Identity": "Admin Audit Log Settings", "UnifiedAuditLogIngestionEnabled": True}),
    "protection_alerts": _alerts,
    "dlp_compliance_policies": _dlp_gate(_dlp_policies),
    "dlp_compliance_rules": _dlp_gate(_dlp_rules),
}
# Licence flags first (they gate the sections after them), then the sections in a stable order.
for _order, _section in enumerate(("defender_license", "defender_dlp_license", *sorted(set(_BUILDERS) - set(LICENCE_SECTIONS))), start=50):
    REGISTRY.register(PROVIDER, _section, _BUILDERS[_section], order=_order)


def sample_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The ``exchange_policy`` operations for the Security Suite sections, with the licence refusals the collector writes."""
    policy: dict[str, Any] = {}
    for section in ROW_SECTIONS:
        if section in sections:
            policy[OPERATIONS[section]] = envelope(sections[section])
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


def export_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The ProviderSettingsExport keys for the Security Suite sections, with the Security Suite command ledger."""
    view = {s: copy.deepcopy(sections[s]) for s in SECURITY_SECTIONS if s in sections}
    if view:
        view[f"{LEDGER_SECURITY}_successful_commands"] = list(SECURITY_COMMANDS)
        view[f"{LEDGER_SECURITY}_unsuccessful_commands"] = []
    return view
