"""Baseline alignment and Microsoft Secure Score reconciliation.

The report pack carries a ``baseline_alignment`` section built from the
shipped control mappings (``configs/control-mappings.json``), the framework
catalog (``configs/framework-catalog.json``), the run's findings, and the
collector coverage ledger. It answers two reviewer questions:

* Which benchmark controls did this run touch, and did they pass, fail, or go
  unassessed? A rule passes only when it was actually evaluated: every collector
  that feeds it completed and the inputs it reads were present. Absence of a
  finding is never treated as evidence on its own.
* Where does Microsoft Secure Score agree or disagree with Auditex?

Everything here is derived from local bundle data. Nothing calls a tenant.
"""
from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import break_glass, endpoint_posture, exchange_protection, sms_voice_retirement
from .app_password_lifetime import NOT_READ as APP_POLICY_NOT_READ
from .attack_graph import GRAPH_APP_ROLE_IDS, TIER0_ROLE_TEMPLATES, analyze_attack_graph
from .breach import DEFAULT_WINDOW_DAYS, coverage_checks
from .cis_authentication_strength import FINDING_RULES as _CIS_V8_STRENGTH_RULES
from .collection_gaps import bounded_sample_gap
from .conditional_access_plans import clear_reason
from .cyber_essentials import CE_FRAMEWORK_KEY, build_cyber_essentials_section
from .dns_lookup import (
    DNS_RECORD_SECTIONS,
    applied_dmarc_policy,
    dmarc_policy_valid,
    dmarc_undecided_rules,
    judged_record_sections,
    sends_no_mail,
    unresolved_sections,
)
from .effective_admins import (
    CIS_V8_GLOBAL_ADMIN_COUNT_RULE,
    cis_v8_global_admin_count_outside_range,
    cis_v8_global_admin_users,
)
from .effective_admins import (
    SECTION as _ADMIN_SET_SECTION,
)
from .effective_admins import (
    STATE_COMPLETE as _ADMIN_SET_COMPLETE,
)
from .effective_admins import (
    SUMMARY_KIND as _ADMIN_SUMMARY_KIND,
)
from .exposure_lookup import mta_sts_policy_answered
from .external_sharing import (
    CIS_V8_SHARING_RULES,
    EXTERNAL_SHARING_RULE,
    FEDERATION_UNKNOWN,
    SETTING_RULES,
    cis_v8_sharing_verdict,
    setting_inputs_gap,
)
from .identity_controls import (
    CONTROL_ADMIN_MFA,
    CONTROL_EFFECTIVE_MFA,
    CONTROL_LEGACY_AUTH,
    CONTROL_USER_CONSENT,
    VERDICT_ENFORCED,
    VERDICT_ENFORCED_WITH_EXCLUSIONS,
    VERDICT_NOT_ENFORCED,
)
from .identity_controls import (
    SECTION as _IDENTITY_CONTROL_SECTION,
)
from .resources import resolve_resource_path
from .waivers import has_matching_waiver, is_accepted_status

BASELINE_ALIGNMENT_SCHEMA_VERSION = "2026-10-20"
BASELINE_FRAMEWORK_KEYS = ("cis_m365_v8", "cis_m365_v7", "cisa_scuba", "ms_secure_score", "ms_zero_trust", "mcsb", CE_FRAMEWORK_KEY)
SECURE_SCORE_LOW_THRESHOLD_PERCENT = 50.0

_FRAMEWORK_CATALOG_PATH = Path("configs/framework-catalog.json")
_CONTROL_MAPPINGS_PATH = Path("configs/control-mappings.json")

# The collectors whose successful run means a rule was evaluated. Rules are
# looked up by exact id first (every collector listed must be complete), then
# by namespace (the text before the first dot). Add new namespaces here when a
# new rule family ships; unknown namespaces report ``not_assessed`` unless a
# finding fails. Rules that read evidence from a different collector than their
# namespace suggests (detection signals, attack paths) are listed by id.
# Google Workspace rules that reach a Cyber Essentials requirement, and the collector each reads. Google rules have no
# namespace in ``_NAMESPACE_COLLECTORS`` (the Microsoft collector map), so each is listed by id.
_GOOGLE_RULE_COLLECTORS = {
    "google.admin_2sv_not_enforced": ("google_directory",),
    "google.admin_2sv_not_enrolled": ("google_directory",),
    "google.user_2sv_not_enforced": ("google_directory",),
    "google.user_2sv_not_enrolled": ("google_directory",),
    "google.org_2sv_policy_not_enforced": ("google_policies",),
    "google.stale_user": ("google_directory",),
    "google.never_logged_in_user": ("google_directory",),
    "google.admin_stale_login": ("google_directory",),
    "google.suspended_admin": ("google_directory",),
    "google.super_admin_sprawl": ("google_directory",),
    "google.chromeos_device_past_aue": ("google_devices",),
    "google.drive_anyone_with_link": ("google_drive_posture",),
    "google.drive_public_discoverable": ("google_drive_posture",),
    "google.calendar_public_acl": ("google_calendar_posture",),
    "google.group_public_view": ("google_groups_settings",),
}
# The coverage list each Google rule reads, so a clean result over a list that was cut short is not a pass.
_GOOGLE_RULE_LISTS = {
    "google_directory": "google_directory.users",
    "google_devices": "google_devices.chromeosDevices",
}
GOOGLE_PLATFORM = "google_workspace"
_RULE_COLLECTORS = {
    **_GOOGLE_RULE_COLLECTORS,
    # Registration comes from auth_methods; who is a Global Administrator or holds an
    # administrator role comes from the identity collector's role assignments.
    "identity.global_admin_mfa_not_registered": ("auth_methods", "identity"),
    "identity.privileged_mfa_not_registered": ("auth_methods", "identity"),
    "identity.user_mfa_not_registered": ("auth_methods",),
    "identity.mfa_phone_only": ("auth_methods",),
    "identity.mfa_phone_only_unverified": ("auth_methods",),
    "attack_path.no_mfa_to_tier0": ("identity", "auth_methods"),
    # The graph these paths walk is built from more than the role assignments: application and service principal
    # ownership and grants (app_consent), group membership and application owners (directory_relationships) and
    # PIM-eligible assignments (identity_governance). A path hidden by a gap in any of them is not a clean result.
    "attack_path.app_owner_to_tier0": ("identity", "app_consent", "directory_relationships"),
    "attack_path.privilege_escalation": ("identity", "app_consent", "directory_relationships"),
    # The licence flags of an administrator come from the licensing collector.
    "identity.admin_holds_productivity_licence": ("identity", "licensing"),
    "detection.unified_audit_log_disabled": ("exchange_policy",),
    "detection.mailbox_audit_disabled": ("exchange_policy",),
    "detection.mailbox_audit_bypass": ("exchange_policy",),
    "detection.no_alert_policies": ("exchange_policy",),
    "detection.no_risk_based_policies": ("conditional_access",),
    "detection.signin_logs_unavailable": ("security",),
    # An external principal is one outside the tenant's own domains, which domains_hybrid reads.
    "sharepoint.external_principal": ("sharepoint_access", "domains_hybrid"),
    # Breach sweep credential and consent rules: privilege comes from consents (app roles) and role assignments, and the
    # tenant's own id from the registered applications that identity reads.
    "breach.first_party_sp_credential": ("app_credentials",),
    "breach.sp_credential_added": ("app_credentials", "app_consent", "identity"),
    "breach.privileged_app_credential_added": ("app_credentials", "app_consent", "identity"),
    "breach.app_credential_added": ("app_credentials", "security"),
    "breach.unverified_app_high_scope_consent": ("app_consent", "identity"),
    # Each of these reads one normalised section (see ``configs/breach-signals.json``). The domain rules judge the
    # filtered directory-audit read the security collector makes (``breach_audit_events``); the Conditional Access rule
    # reads the policy graph, whose non-break-glass exclusions are resolved against the identity collector's accounts
    # (``break_glass_assessment``); the inbox rules read the rules the mailbox_forwarding collector lists.
    # The breach read is scoped out of the collector's status, so a failed or partial ``breachAudits`` read leaves
    # ``security`` ok; the domain rules therefore also judge that read's own state (``_breach_domain_inputs_gap``).
    "breach.domain_added_recent": ("security",),
    "breach.domain_federation_changed": ("security",),
    "breach.ca_exclusion_recent": ("conditional_access", "identity"),
    "breach.inbox_rule_forward_and_hide": ("mailbox_forwarding",),
    "breach.inbox_rule_obscure_name": ("mailbox_forwarding",),
    # The registered breach checks also judge each read's own coverage. Partner audit enrichment does not determine
    # whether inbound sync is allowed, and credential privilege enrichment does not determine whether a credential was added.
    "breach.consent_granted_recent": ("security",),
    "breach.cross_tenant_sync_inbound": ("cross_tenant_access",),
    "breach.federated_credential_added": ("security",),
    "breach.federation_config_suspicious": ("domains_hybrid",),
    "breach.inbox_rule_deletes_security_sender": ("mailbox_forwarding",),
    "breach.partner_added_recent": ("security",),
}
# Collectors a rule also needs, where "complete" or "not_applicable" (skipped because the tenant
# cannot have the data, for example no licence) both mean the evidence is as complete as it can be.
# A collector that was blocked, partial, failed or never ran is still a gap.
_RULE_COLLECTORS_NOT_APPLICABLE_OK = {
    # PIM-eligible administrators come from identity governance.
    CIS_V8_GLOBAL_ADMIN_COUNT_RULE: ("identity_governance",),
    "identity.privileged_mfa_not_registered": ("identity_governance",),
    # The attack-path graph reads PIM-eligible assignments from identity governance too.
    "attack_path.app_owner_to_tier0": ("identity_governance",),
    "attack_path.privilege_escalation": ("identity_governance",),
}
_NAMESPACE_COLLECTORS = {
    "app_consent": "app_consent",
    "attack_path": "identity",
    "app_credentials": "app_credentials",
    "ca": "conditional_access",
    "consent_policy": "consent_policy",
    "cross_tenant_access": "cross_tenant_access",
    "dns_posture": "dns_posture",
    "exchange": "exchange_policy",
    "exposure": "dns_posture",
    "external_identity": "external_identity",
    "identity": "identity",
    "identity_governance": "identity_governance",
    "intune": "intune",
    "intune_depth": "intune_depth",
    "mailbox_forwarding": "mailbox_forwarding",
    "onedrive": "onedrive_posture",
    "reports_usage": "reports_usage",
    "secure_score": "defender",
    "security": "security",
    "service_health": "service_health",
    "sharepoint": "sharepoint_access",
    "teams": "teams_policy",
}
# Detection rule -> detection signal that decides whether it was evaluated. Mirrors
# ``_DETECTION_SIGNAL_RULES`` in findings.py (a test keeps the two in step).
_DETECTION_RULE_SIGNALS = {
    "detection.unified_audit_log_disabled": "unified_audit_log",
    "detection.mailbox_audit_disabled": "mailbox_audit_default",
    "detection.mailbox_audit_bypass": "mailbox_audit_bypass_clear",
    "detection.no_alert_policies": "alert_policies",
    "detection.no_risk_based_policies": "risk_based_conditional_access",
    "detection.signin_logs_unavailable": "signin_logs",
}
# Rules decided by a tenant-level identity control verdict -> the verdict controls that must be
# known (not ``unknown``) for the rule to count as evaluated. ``ca.enforcement_unverified`` is the
# diagnostic an ``unknown`` MFA or legacy-authentication verdict raises, so it is clean only when
# both verdicts are known. Mirrors ``_UNVERIFIED_CONTROL_RULES`` in findings.py (a test keeps them in step).
_RULE_VERDICT_CONTROLS = {
    **{rule: (control,) for control, rule in _CIS_V8_STRENGTH_RULES.items()},
    "ca.mfa_not_enforced": (CONTROL_EFFECTIVE_MFA,),
    "ca.mfa_split_across_policies": (CONTROL_EFFECTIVE_MFA,),
    "ca.admin_mfa_not_enforced": (CONTROL_ADMIN_MFA,),
    "ca.admin_phishing_resistant_mfa_not_enforced": (CONTROL_ADMIN_MFA,),
    "ca.admin_mfa_role_set_incomplete": (CONTROL_ADMIN_MFA,),
    "ca.legacy_auth_not_blocked": (CONTROL_LEGACY_AUTH,),
    "ca.enforcement_unverified": (CONTROL_EFFECTIVE_MFA, CONTROL_ADMIN_MFA, CONTROL_LEGACY_AUTH),
    "consent_policy.user_consent_unrestricted": (CONTROL_USER_CONSENT,),
    "consent_policy.user_consent_limited": (CONTROL_USER_CONSENT,),
    "consent_policy.user_consent_unverified": (CONTROL_USER_CONSENT,),
}
# The narrower verdicts of a control's record that a rule judges beside the main one.
_RULE_VERDICT_FIELDS = {
    "ca.mfa_split_across_policies": ("single_policy_verdict",),
    "ca.admin_phishing_resistant_mfa_not_enforced": (
        "phishing_resistant_verdict",
        "phishing_resistant_role_catalog_verdict",
    ),
    "ca.admin_mfa_role_set_incomplete": ("role_catalog_verdict",),
}
_USER_CONSENT_BREACH_VERDICTS = {
    "consent_policy.user_consent_limited": "limited",
    "consent_policy.user_consent_unrestricted": "unrestricted",
}
# Rules that read the effective administrator set (``normalized/effective_admin_set.json``). Each is
# evaluated only when the set is ``complete``: a role-assignment, PIM-schedule or group-membership read
# that was blocked, truncated or not run can hide an administrator, so a clean result is not a pass.
# ``identity.admin_set_unverified`` is the diagnostic an ``unknown`` set raises. Mirrors the rules in
# findings.py that call ``_effective_admins`` (a test keeps them in step).
_ADMIN_SET_RULES = frozenset(
    {
        CIS_V8_GLOBAL_ADMIN_COUNT_RULE,
        "identity.global_admin_singleton",
        "identity.global_admin_sprawl",
        "identity.global_admin_disabled",
        "identity.global_admin_stale_password",
        "identity.global_admin_mfa_not_registered",
        "identity.privileged_mfa_not_registered",
        "identity.privileged_stale_account",
        "identity.admin_holds_productivity_licence",
        "identity.guest_with_privileged_role",
        "identity.service_principal_privileged_role",
        "identity.admin_set_unverified",
        "attack_path.no_mfa_to_tier0",
    }
)
_ADMIN_LICENCE_RULE = "identity.admin_holds_productivity_licence"
_STALE_GUEST_RULE = "identity.stale_guest"
# Rules that read user sign-in activity, which needs Microsoft Entra ID P1 or P2 (``userSignInActivity``).
_SIGNIN_ACTIVITY_RULES = frozenset(
    {"identity.stale_enabled_account", "identity.privileged_stale_account", _STALE_GUEST_RULE}
)
# Sections a licence can refuse (error class ``license_required``) without the rest of the collector failing.
# A collector that is partial for no other reason still evidences every rule that does not read the section:
# ``identity`` for everything but the sign-in rules, ``identity_governance`` (PIM schedules, which the
# effective administrator set already reads as "no PIM") for the rules that tolerate it.
_LICENCE_GATED_SECTIONS = {
    # Marker for the projection; this entry has no effect on rule evaluation today.
    "exchange_policy": frozenset({"atpProtectionPolicyRules", "atpPolicyForO365"}),
    "identity": frozenset({"userSignInActivity"}),
    # The PIM role policy reads are licence-gated the same way (Microsoft Entra ID P2 or Governance). The rules fan-out row
    # derives from the rule reads and carries their ``license_required`` when every failed read was refused for a licence.
    "identity_governance": frozenset(
        {
            "roleAssignmentSchedules",
            "roleEligibilitySchedules",
            "roleManagementPolicyAssignments",
            "roleManagementPolicyRules",
            "roleManagementPolicyRulesFanout",
        }
    ),
}
# Section-scoped reads that feed only a projection section, never a baseline rule: their failure is a named section gap and
# does not decide whether a collector is otherwise licence-limited (M08-T14: the schedule instances feed privileged_roles).
_PROJECTION_ONLY_SECTIONS = {"identity_governance": frozenset({"roleAssignmentScheduleInstances"})}
_MTA_STS_POLICY_RULES = frozenset({"dns_posture.mta_sts_policy_invalid", "dns_posture.mta_sts_testing_mode"})
# Rules judged on the rows they read, not on whether their whole collector completed. ``exchange_policy`` runs a dozen
# commands and is partial whenever one of them is not available (``Get-ProtectionAlert`` needs a Security & Compliance
# session that app-only runs never open), which would keep these rules, and CIS 2.1.9 and SCuBA MS.EXO.3.1v1 with them,
# from ever reading ``pass``. Each rule's own command rows are checked by ``exchange_protection.inputs_gap``.
INPUT_JUDGED_RULES = frozenset(exchange_protection.RULES) | CIS_V8_SHARING_RULES
_NOT_ASSESSED = "not_assessed"
_STATUS_ORDER = ("fail", "accepted_risk", "pass", _NOT_ASSESSED)


def rule_judged_on_inputs(rule_id: str) -> bool:
    """Whether ``rule_id`` is judged on its own input rows instead of its collector's overall status."""
    return rule_id in INPUT_JUDGED_RULES


def _read_json(path: Path) -> Any:
    try:
        return json.loads(resolve_resource_path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError):
        return {}


@lru_cache(maxsize=1)
def load_framework_catalog() -> dict[str, Any]:
    payload = _read_json(_FRAMEWORK_CATALOG_PATH)
    return payload if isinstance(payload, dict) else {}


@lru_cache(maxsize=1)
def _shipped_control_mappings() -> dict[str, dict[str, list[str]]]:
    payload = _read_json(_CONTROL_MAPPINGS_PATH)
    if not isinstance(payload, Mapping):
        return {}
    return {
        str(rule_id): {str(key): [str(item) for item in value] for key, value in mapping.items() if isinstance(value, list)}
        for rule_id, mapping in payload.items()
        if isinstance(rule_id, str) and not rule_id.startswith("_") and isinstance(mapping, Mapping)
    }


@lru_cache(maxsize=1)
def _shipped_cyber_essentials_confidence() -> dict[str, dict[str, str]]:
    """``rule id -> requirement id -> full|partial`` from the shipped control mappings."""
    payload = _read_json(_CONTROL_MAPPINGS_PATH)
    table = payload.get("_cyber_essentials_confidence") if isinstance(payload, Mapping) else None
    if not isinstance(table, Mapping):
        return {}
    return {
        str(rule_id): {str(requirement): str(value) for requirement, value in requirements.items()}
        for rule_id, requirements in table.items()
        if isinstance(requirements, Mapping)
    }


@lru_cache(maxsize=1)
def _shipped_verdict_basis_requirements() -> dict[str, dict[str, Any]]:
    """``rule id -> {control, requires, frameworks}`` from ``_verdict_basis_requirements`` in the control mappings.

    A benchmark control listed here is met only when the rule's identity control verdict rests on ``requires`` (a
    qualifying Conditional Access policy), not on security defaults alone: CIS 5.2.2.x and the SCuBA Conditional
    Access controls audit a policy, and security defaults are not one. Cyber Essentials, Zero Trust and Secure Score
    are not listed and keep reading the verdict as it is.
    """
    payload = _read_json(_CONTROL_MAPPINGS_PATH)
    table = payload.get("_verdict_basis_requirements") if isinstance(payload, Mapping) else None
    if not isinstance(table, Mapping):
        return {}
    result: dict[str, dict[str, Any]] = {}
    for rule_id, spec in table.items():
        if not isinstance(spec, Mapping) or not spec.get("control") or not spec.get("requires"):
            continue
        frameworks = spec.get("frameworks")
        result[str(rule_id)] = {
            "control": str(spec["control"]),
            "requires": str(spec["requires"]),
            "frameworks": {
                str(framework): [str(item) for item in controls]
                for framework, controls in (frameworks.items() if isinstance(frameworks, Mapping) else ())
                if isinstance(controls, list)
            },
        }
    return result


def _basis_requirement_gap(
    rule_id: str,
    framework: str,
    control_id: str,
    snapshot: Mapping[str, Any] | None,
    requirements: Mapping[str, Mapping[str, Any]],
) -> str | None:
    """Why a passing rule does not meet this benchmark control: its verdict rests on a basis the control does not accept."""
    requirement = requirements.get(rule_id)
    if requirement is None or control_id not in (requirement["frameworks"].get(framework) or []) or snapshot is None:
        return None
    verdict = next(
        (record for record in _records(snapshot, _IDENTITY_CONTROL_SECTION) if record.get("control") == requirement["control"]),
        None,
    )
    if verdict is None:
        return None
    basis = [str(item) for item in verdict.get("basis") or []]
    if requirement["requires"] in basis:
        return None
    return f"{requirement['requires']}_required:basis_{'+'.join(basis) or 'none'}"


def framework_entry(framework: str) -> dict[str, Any]:
    frameworks = load_framework_catalog().get("frameworks")
    entry = frameworks.get(framework) if isinstance(frameworks, Mapping) else None
    return dict(entry) if isinstance(entry, Mapping) else {}


def framework_control_title(framework: str, control_id: str) -> str | None:
    controls = framework_entry(framework).get("controls")
    if not isinstance(controls, Mapping):
        return None
    value = controls.get(control_id)
    if isinstance(value, Mapping):
        title = value.get("title")
        return str(title) if title else None
    return str(value) if value else None


def rule_evidence_collectors(rule_id: str) -> tuple[str, ...]:
    """Every collector that must complete before ``rule_id`` counts as evaluated.

    Collectors that may also be ``not_applicable`` (see ``unmet_rule_collectors``) come last.
    """
    if rule_id in _RULE_COLLECTORS:
        required: tuple[str, ...] = _RULE_COLLECTORS[rule_id]
    else:
        collector = _NAMESPACE_COLLECTORS.get(rule_id.split(".", 1)[0])
        required = (collector,) if collector else ()
    if not required:
        return ()
    return (*required, *_RULE_COLLECTORS_NOT_APPLICABLE_OK.get(rule_id, ()))


def unmet_rule_collectors(
    rule_id: str, *, complete: Collection[str], not_applicable: Collection[str] = ()
) -> list[str]:
    """The collectors ``rule_id`` needs that neither completed nor (where allowed) were not applicable."""
    if rule_id in INPUT_JUDGED_RULES:
        return []
    tolerant = _RULE_COLLECTORS_NOT_APPLICABLE_OK.get(rule_id, ())
    return [
        collector
        for collector in rule_evidence_collectors(rule_id)
        if collector not in complete and not (collector in tolerant and collector in not_applicable)
    ]


def _records(snapshot: Mapping[str, Any] | None, section: str) -> list[dict[str, Any]]:
    if not isinstance(snapshot, Mapping):
        return []
    payload = snapshot.get(section)
    rows = payload.get("records") if isinstance(payload, Mapping) else None
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) else None


def latest_secure_score(normalized_snapshot: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Return the newest ``security_scores`` record with its percentage, or ``None`` when it holds no usable score.

    An older score never stands in for a newest one that cannot be read: it would be judged as today's.
    """
    dated = []
    for record in _records(normalized_snapshot, "security_scores"):
        try:
            instant = endpoint_posture.parse_timestamp(record.get("created"))
        except OverflowError:
            continue
        if instant is not None:
            dated.append((instant, record))
    if not dated:
        return None
    _, record = max(dated, key=lambda entry: (entry[0], str(entry[1].get("id") or "")))
    current, maximum = _number(record.get("current_score")), _number(record.get("max_score"))
    # A score outside 0 to the maximum, or one that is no finite number, is no reading of the score.
    if current is None or maximum is None or not 0 < maximum < math.inf or not 0 <= current <= maximum:
        return None
    return {
        "record": record,
        "id": record.get("id"),
        "created": record.get("created"),
        "current_score": current,
        "max_score": maximum,
        "percentage": round(current / maximum * 100, 1),
    }


def _finding_state(finding: Mapping[str, Any]) -> str:
    """``open``, ``accepted`` or ``closed``. An unknown status counts as open (fail closed).

    ``closed`` and ``resolved`` are never written by the engine, so one without the waiver that stands behind it
    is an edit and the finding stays open, as in the gate (``auditex.gate``).
    """
    status = str(finding.get("status") or "open").strip().lower()
    if is_accepted_status(status):
        return "accepted"
    if status in {"resolved", "closed"}:
        return "closed" if has_matching_waiver(finding) else "open"
    return "open"


def _threshold_exemptions(findings: list[dict[str, Any]]) -> dict[str, set[str]]:
    """Framework -> ids of findings whose bound for that framework was not breached.

    A count rule states, per framework, the bound it tested (``framework_thresholds``). A finding
    raised for CIS's two-to-four Global Administrators while SCuBA allows up to eight must fail only
    the CIS controls. A framework the finding does not list has no bound of its own and takes the
    finding as it is. A null ``breached`` was not established: the rule's input check withholds the control then.
    """
    exempt: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        thresholds = finding.get("framework_thresholds")
        if not isinstance(thresholds, list):
            continue
        for entry in thresholds:
            if isinstance(entry, Mapping) and entry.get("framework") and entry.get("breached", True) in (False, None):
                exempt[str(entry["framework"])].add(str(finding.get("id") or ""))
    return exempt


def _open_findings_by_rule(
    findings: list[dict[str, Any]], *, exempt_ids: Collection[str] = ()
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    open_by_rule: dict[str, list[str]] = defaultdict(list)
    accepted_by_rule: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        rule_id = str(finding.get("rule_id") or "")
        if not rule_id or str(finding.get("id") or "") in exempt_ids:
            continue
        state = _finding_state(finding)
        if state == "closed":
            continue
        target = open_by_rule if state == "open" else accepted_by_rule
        target[rule_id].append(str(finding.get("id") or rule_id))
    return open_by_rule, accepted_by_rule


def unmapped_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Findings that carry no ``rule_id``, so no baseline control can see them.

    They never reach a control row. Counting them here keeps them visible next to
    the per-framework roll-ups instead of letting a control read ``pass`` while
    an open finding in the same area exists.
    """
    rows = [row for row in findings if isinstance(row, Mapping) and not str(row.get("rule_id") or "").strip()]
    states = [_finding_state(row) for row in rows]
    collectors = _count(str(row.get("collector") or "unknown") for row in rows)
    return {
        "count": len(rows),
        "open_count": states.count("open"),
        "accepted_count": states.count("accepted"),
        # A list, not a mapping: collector names such as ``app_credentials`` would trip the
        # bundle's sensitive-key scan if used as object keys.
        "collectors": [{"collector": name, "count": count} for name, count in sorted(collectors.items())],
        "finding_ids": sorted({str(row.get("id") or "") for row in rows if row.get("id")})[:20],
    }


def _microsoft_state(score: float | None, maximum: float | None, percent: float | None) -> str:
    if score is None and percent is None:
        return "no_data"
    if maximum is not None and maximum > 0 and score is not None:
        percent = score / maximum * 100
    if percent is None:
        return "no_data" if score is None else ("not_implemented" if score <= 0 else "partial")
    if percent >= 100:
        return "implemented"
    if percent <= 0:
        return "not_implemented"
    return "partial"


def _control_maximum(profiles: list[dict[str, Any]]) -> tuple[float | None, bool]:
    maxima: set[float | None] = set()
    for profile in profiles:
        raw = profile.get("max_score")
        maximum = _number(raw)
        if raw not in (None, "") and (maximum is None or maximum <= 0):
            return None, False
        maxima.add(maximum)
    if len(maxima) > 1:
        return None, False
    return next(iter(maxima), None), True


def _control_reading(
    records: list[Mapping[str, Any]], maximum: float | None,
) -> tuple[float | None, float | None]:
    readings = set()
    for record in records:
        raw_score = record.get("score")
        raw_percent = record.get("score_in_percentage")
        score, percent = _number(raw_score), _number(raw_percent)
        if raw_score not in (None, "") and (score is None or score < 0 or (maximum is not None and score > maximum)):
            return None, None
        if raw_percent not in (None, "") and (percent is None or not 0 <= percent <= 100):
            return None, None
        readings.add((score, percent))
    return next(iter(readings)) if len(readings) == 1 else (None, None)


def _agreement(auditex_state: str, microsoft_state: str) -> str:
    if microsoft_state == "no_data":
        return "no_microsoft_data"
    microsoft_gap = microsoft_state != "implemented"
    if auditex_state in {"fail", "accepted_risk"}:
        return "agrees" if microsoft_gap else "auditex_only"
    if microsoft_gap:
        return "microsoft_only"
    return "agrees" if auditex_state == "no_finding" else "auditex_not_assessed"


def build_secure_score_reconciliation(
    findings: list[dict[str, Any]],
    normalized_snapshot: Mapping[str, Any] | None,
    *,
    mappings: Mapping[str, Mapping[str, list[str]]] | None = None,
    control_statuses: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compare Microsoft Secure Score control results with Auditex findings.

    ``control_statuses`` maps a control profile id to its status in the ``ms_secure_score`` framework.
    ``auditex_state`` is ``fail`` (an open finding), ``accepted_risk`` (only waived findings), ``no_finding`` (every
    mapped rule was evaluated and found nothing) or ``not_assessed`` (no finding, and not every rule was evaluated).

    ``agreement`` values: ``agrees`` (both see a gap, accepted or not, or
    neither does), ``auditex_only`` (Auditex sees a gap but Microsoft scores the
    control as fully implemented), ``microsoft_only`` (Microsoft reports a gap
    and Auditex has no finding, which can also mean the rule was not
    assessed), ``auditex_not_assessed`` (Microsoft scores the control as fully
    implemented and Auditex could not check it), ``no_microsoft_data`` (no
    control score in the snapshot).
    """
    mapping_rows = mappings if mappings is not None else _shipped_control_mappings()
    rules_by_control: dict[str, set[str]] = defaultdict(set)
    for rule_id, mapping in mapping_rows.items():
        for control_id in mapping.get("ms_secure_score") or []:
            rules_by_control[str(control_id)].add(rule_id)
    for finding in findings:
        framework_mappings = finding.get("framework_mappings")
        if isinstance(framework_mappings, Mapping):
            for control_id in framework_mappings.get("ms_secure_score") or []:
                rules_by_control[str(control_id)].add(str(finding.get("rule_id") or finding.get("id") or ""))

    latest = latest_secure_score(normalized_snapshot)
    control_scores: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    latest_controls = latest["record"].get("control_scores") if latest else None
    if isinstance(latest_controls, list):
        for row in latest_controls:
            if isinstance(row, Mapping) and row.get("control_name"):
                control_scores[str(row["control_name"])].append(row)
    profiles: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in _records(normalized_snapshot, "security_score_control_profiles"):
        if record.get("id"):
            profiles[str(record["id"])].append(record)
    open_by_rule, _ = _open_findings_by_rule(findings)

    rows: list[dict[str, Any]] = []
    for control_id in sorted(rules_by_control):
        rule_ids = sorted(item for item in rules_by_control[control_id] if item)
        open_ids = sorted({finding_id for rule_id in rule_ids for finding_id in open_by_rule.get(rule_id, [])})
        control_profiles = profiles.get(control_id, [])
        maximum, usable_maximum = _control_maximum(control_profiles)
        score, percent = _control_reading(control_scores.get(control_id, []), maximum) if usable_maximum else (None, None)
        microsoft_state = _microsoft_state(score, maximum, percent)
        status = (control_statuses or {}).get(control_id)
        auditex_state = "fail" if open_ids else {"pass": "no_finding", "accepted_risk": "accepted_risk"}.get(str(status), _NOT_ASSESSED)
        rows.append(
            {
                "control_profile_id": control_id,
                "title": next((row["title"] for row in reversed(control_profiles) if row.get("title")), None)
                or framework_control_title("ms_secure_score", control_id),
                "microsoft_score": score,
                "microsoft_max_score": maximum,
                "microsoft_state": microsoft_state,
                "auditex_rule_ids": rule_ids,
                "auditex_state": auditex_state,
                "auditex_open_finding_count": len(open_ids),
                "auditex_finding_ids": open_ids[:20],
                "agreement": _agreement(auditex_state, microsoft_state),
            }
        )
    overall = None
    if latest:
        overall = {key: latest[key] for key in ("id", "created", "current_score", "max_score", "percentage")}
    return {
        "available": latest is not None,
        "threshold_percent": SECURE_SCORE_LOW_THRESHOLD_PERCENT,
        "overall": overall,
        "control_profile_count": len(profiles),
        "controls": rows,
        "agreement_counts": dict(sorted(_count(row["agreement"] for row in rows).items())),
    }


def _count(values: Any) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for value in values:
        counts[str(value)] += 1
    return dict(counts)


def _collectors_with_status(coverage_ledger: list[dict[str, Any]] | None, predicate: Any) -> set[str]:
    names: set[str] = set()
    for row in coverage_ledger or []:
        if isinstance(row, Mapping) and predicate(str(row.get("coverage_status") or "")):
            names.add(str(row.get("collector") or ""))
    return names


def _complete_collectors(coverage_ledger: list[dict[str, Any]] | None) -> set[str]:
    return _collectors_with_status(coverage_ledger, lambda status: status.startswith("complete"))


def _licence_limited_collectors(coverage_ledger: list[dict[str, Any]] | None) -> set[str]:
    """Collectors that are partial only because a licence-gated section was refused with ``license_required``.

    Every diagnostic of the collector must be such a refusal of one of its licence-gated sections; any other
    diagnostic (a failed users read, a truncated list, incomplete evidence) leaves the collector partial.
    """
    limited: set[str] = set()
    for row in coverage_ledger or []:
        if not isinstance(row, Mapping) or str(row.get("coverage_status") or "") != "partial_success":
            continue
        collector = str(row.get("collector") or "")
        gated = _LICENCE_GATED_SECTIONS.get(collector)
        projection_only = _PROJECTION_ONLY_SECTIONS.get(collector, frozenset())
        listed = [item for item in row.get("diagnostics") or [] if isinstance(item, Mapping)]
        diagnostics = [item for item in listed if item.get("item") not in projection_only]
        if gated and diagnostics and all(
            item.get("error_class") == "license_required" and item.get("item") in gated for item in diagnostics
        ):
            limited.add(collector)
    return limited


def _not_applicable_collectors(coverage_ledger: list[dict[str, Any]] | None) -> set[str]:
    return _collectors_with_status(coverage_ledger, lambda status: status == "not_applicable")


def _dmarc_pct_unreadable(record: Mapping[str, Any]) -> bool:
    """Whether a domain's DMARC enforcement cannot be read, so ``dns_posture.dmarc_pct_partial`` can neither pass nor
    fail on it. The publication flag counts only as a real ``True`` or ``False`` (a string, ``None`` or missing flag is
    unreadable). A published record needs a readable ``pct`` (the parser writes 100 for an absent tag, RFC 7489
    section 6.3) and a readable policy, since only ``quarantine`` and ``reject`` are evaluated for partial enforcement;
    DMARC data beside a ``False`` flag is unreadable too. The companion ``dmarc_pct_partial`` flag is never read: the
    finding comes from the percentage alone."""
    present = record.get("dmarc_present")
    if present is not True and present is not False:
        return True
    pct = record.get("dmarc_pct")
    if present is True:
        return not (type(pct) is int and 0 <= pct <= 100) or applied_dmarc_policy(record) is None
    return pct is not None


_DMARC_POLICY_RULES = frozenset(
    {"dns_posture.dmarc_monitor_only", "dns_posture.dmarc_policy_invalid", "dns_posture.dmarc_not_reject"}
)
_DMARC_REPORT_COUNTS = {
    "dns_posture.dmarc_rua_missing": "dmarc_rua_count", "dns_posture.dmarc_rua_invalid": "dmarc_rua_count",
    "dns_posture.dmarc_ruf_missing": "dmarc_ruf_count",
}


# CIS 2.1.10 excuses a missing report address of a domain that sends no mail.
_DMARC_NO_MAIL_RULES = frozenset({"dns_posture.dmarc_rua_missing", "dns_posture.dmarc_ruf_missing"})


def _no_mail_undecided(record: Mapping[str, Any], rule_id: str) -> bool:
    """Whether the address is missing and a lost SPF or DKIM answer leaves open if the domain is excused from it."""
    return (record.get("dmarc_present") is True and record.get(_DMARC_REPORT_COUNTS[rule_id]) == 0
            and applied_dmarc_policy(record) == "reject" and sends_no_mail(record) is None)


def _dmarc_record_unreadable(record: Mapping[str, Any], rule_id: str) -> bool:
    """Whether a domain's DMARC record leaves ``rule_id`` undecided: the publication flag is not a real ``True`` or
    ``False``, or the record is published and the part the rule reads, its policy or its report addresses, was not read
    or is given more than once.
    """
    present = record.get("dmarc_present")
    if present is not True:
        return present is not False
    if rule_id in _DMARC_POLICY_RULES:
        valid = dmarc_policy_valid(record)
        # The policy that applies is unknown for an inherited record with two ``sp=`` tags, although its ``p=`` is valid.
        undecided = valid is True and applied_dmarc_policy(record) is None
        return valid is None or (undecided and rule_id != "dns_posture.dmarc_policy_invalid")
    if rule_id in _DMARC_REPORT_COUNTS:
        return type(record.get(_DMARC_REPORT_COUNTS[rule_id])) is not int
    return False


def _spf_all_unreadable(record: Mapping[str, Any]) -> bool:
    """Whether a published SPF record shows neither its ``all`` qualifier, nor that it has none, nor a ``redirect=``."""
    if record.get("spf_present") is not True:
        return False
    if record.get("spf_all_qualifier") is not None or record.get("spf_all_missing") is True:
        return False
    terms = record.get("spf_mechanisms")
    return not any(str(term).lower().startswith("redirect=") for term in (terms if isinstance(terms, list) else []))


def _dns_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    records = _records(snapshot, "dns_posture_objects")
    if not records:
        return "no_domain_records"
    section = next((name for name in DNS_RECORD_SECTIONS if rule_id.startswith(f"dns_posture.{name}_")), None)
    if any(unresolved_sections(record) if section is None else section in unresolved_sections(record) for record in records):
        return "resolver_error"
    # A rule that judges none of the domains has no answer: a tenant with only its initial domain has no DKIM verdict.
    records = [record for record in records if section is None or section in judged_record_sections(record)]
    if not records:
        return "no_domain_records"
    if rule_id == "dns_posture.spf_passthrough" and any(_spf_all_unreadable(record) for record in records):
        return "spf_all_unreadable"
    if rule_id == "dns_posture.tls_rpt_missing" and any(record.get("tls_rpt_present") is None for record in records):
        # None means the bundle predates TLS-RPT collection, so absence was never checked.
        return "tls_rpt_not_collected"
    if rule_id in _DMARC_NO_MAIL_RULES and any(_no_mail_undecided(record, rule_id) for record in records):
        return "mail_sending_not_established"
    if rule_id == "dns_posture.dmarc_pct_partial" and any(_dmarc_pct_unreadable(record) for record in records):
        return "dmarc_pct_unreadable"
    if section == "dmarc" and any(_dmarc_record_unreadable(record, rule_id) for record in records):
        return "dmarc_record_unreadable"
    if rule_id in _MTA_STS_POLICY_RULES:
        for record in records:
            policy_read = mta_sts_policy_answered(
                record.get("mta_sts_policy_fetch_status"), record.get("mta_sts_policy_http_status")
            )
            # A domain without an MTA-STS record has no policy to evaluate.
            if record.get("mta_sts_dns_present") is not False and not policy_read:
                return "mta_sts_policy_not_fetched"
    return None


def _public_footprint_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    footprint = {str(record.get("domain")) for record in _records(snapshot, "public_footprint_objects")}
    if not footprint:
        return "public_footprint_not_collected"
    # A bundle from before every verified domain had a row stops at the lookup limit.
    verified = {str(record.get("domain")) for record in _records(snapshot, "dns_posture_objects")}
    return "public_footprint_incomplete" if verified - footprint else None


def _detection_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    signal = _DETECTION_RULE_SIGNALS[rule_id]
    for record in _records(snapshot, "detection_signal_objects"):
        if record.get("name") == signal:
            status = str(record.get("status") or "unknown")
            if status in {"on", "off"}:
                return None
            return f"signal_{status}:{record.get('reason') or 'unknown'}"
    return "signal_not_collected"


def _verdict_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    verdicts = {str(record.get("control")): record for record in _records(snapshot, _IDENTITY_CONTROL_SECTION)}
    cis_v8_strength_rule = rule_id in _CIS_V8_STRENGTH_RULES.values()
    for control in _RULE_VERDICT_CONTROLS[rule_id]:
        record = verdicts.get(control)
        if record is None:
            return f"verdict_not_collected:{control}"
        verdict = str(record.get("verdict") or "unknown")
        if verdict == "unknown" or cis_v8_strength_rule and verdict not in (VERDICT_ENFORCED, VERDICT_NOT_ENFORCED):
            # The policies alone answer the question, and only the policy plans keep it open: the reason names them.
            plans_reason = clear_reason(record.get("policy_plans")) if "policies_only_verdict" in record else None
            if cis_v8_strength_rule and verdict == "unknown":
                reasons = record.get("reasons")
                if isinstance(reasons, list) and len(reasons) == 1 and isinstance(reasons[0], str):
                    return reasons[0]
            return plans_reason or f"verdict_unknown:{control}"
        if rule_id in _RULE_VERDICT_FIELDS and control == CONTROL_ADMIN_MFA and record.get("verdict") == "not_enforced":
            # The narrower question is moot, not met, while administrators need no MFA at all.
            return "superseded_by:ca.admin_mfa_not_enforced"
        known_mfa_verdicts = (VERDICT_ENFORCED, VERDICT_ENFORCED_WITH_EXCLUSIONS, VERDICT_NOT_ENFORCED)
        open_fields = [field for field in _RULE_VERDICT_FIELDS.get(rule_id, ()) if record.get(field) not in known_mfa_verdicts]
        if open_fields:
            plans_reason = clear_reason(record.get("policy_plans"))
            causes = {cause for field in open_fields for cause in (record.get("undecided_reasons") or {}).get(field) or []}
            return plans_reason if plans_reason and causes == {plans_reason} else f"verdict_unknown:{control}"
    return None


_GLOBAL_ADMIN_COUNT_RULES = frozenset({"identity.global_admin_singleton", "identity.global_admin_sprawl"})


def global_admin_held_by_a_group(snapshot: Mapping[str, Any]) -> bool:
    """Whether a group holds Global Administrator. The run does not read who is eligible for it in PIM for Groups, so more
    people than the counted ones may get the role: the number has no known upper bound."""
    return any(
        row.get("kind") == "effective_admin" and row.get("principal_type") == "group" and row.get("global_administrator")
        for row in _records(snapshot, _ADMIN_SET_SECTION)
    )


def global_admin_group_without_members(snapshot: Mapping[str, Any]) -> bool:
    """Whether a group with no standing members holds Global Administrator.

    Its members may all be eligible through PIM for Groups, which the run does not collect, so the number of Global
    Administrators is not known.
    """
    return any(
        row.get("kind") == "effective_admin"
        and row.get("principal_type") == "group"
        and row.get("global_administrator")
        and not row.get("expanded_member_count")
        for row in _records(snapshot, _ADMIN_SET_SECTION)
    )


@lru_cache(maxsize=1)
def _global_admin_minimum() -> int:
    """The smallest Global Administrator count any framework asks for (``_rule_thresholds`` in the control mappings)."""
    payload = _read_json(_CONTROL_MAPPINGS_PATH)
    table = payload.get("_rule_thresholds") if isinstance(payload, Mapping) else None
    bounds = table.get("global_administrator_count") if isinstance(table, Mapping) else None
    return min((int(row.get("minimum") or 0) for row in bounds or [] if isinstance(row, Mapping)), default=0)


def _enough_global_admins_only_if_enabled(snapshot: Mapping[str, Any]) -> bool:
    """Whether the minimum is reached only by counting administrators whose account state the run does not know."""
    states = {
        str(row.get("principal_id") or "").lower(): row.get("enabled")
        for row in _records(snapshot, _ADMIN_SET_SECTION)
        if row.get("kind") == "effective_admin" and row.get("counted") and row.get("global_administrator")
    }
    enabled = sum(1 for state in states.values() if state is True)
    usable = sum(1 for state in states.values() if state is not False)
    return enabled < _global_admin_minimum() <= usable


def _admin_set_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """The effective administrator set must be ``complete`` (and, for the licence rule, its licences read)."""
    if snapshot is None:
        return "inputs_not_available"
    if rule_id == CIS_V8_GLOBAL_ADMIN_COUNT_RULE:
        return cis_v8_global_admin_users(snapshot)[1]
    summary = next((row for row in _records(snapshot, _ADMIN_SET_SECTION) if row.get("kind") == _ADMIN_SUMMARY_KIND), None)
    if summary is None:
        return "admin_set_not_collected"
    if summary.get("state") != _ADMIN_SET_COMPLETE:
        return f"admin_set_unknown:{','.join(str(item) for item in summary.get('reasons') or ['unspecified'])}"
    if rule_id in _GLOBAL_ADMIN_COUNT_RULES and global_admin_group_without_members(snapshot):
        return "admin_set_unknown:group_eligible_members_not_collected"
    if rule_id == "identity.global_admin_sprawl" and global_admin_held_by_a_group(snapshot):
        return "admin_set_unknown:group_eligible_members_not_collected"
    if rule_id == "identity.global_admin_singleton" and _enough_global_admins_only_if_enabled(snapshot):
        return "admin_set_unknown:global_admin_account_state_unknown"
    if rule_id == _ADMIN_LICENCE_RULE and summary.get("licence_state") != "known":
        return f"licence_data_unavailable:{','.join(str(item) for item in summary.get('licence_reasons') or ['unspecified'])}"
    return None


def _signin_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """An account can only be called stale when the sign-in activity read covered it.

    ``identity.stale_guest`` judges guests, ``identity.privileged_stale_account`` the administrators (and needs the
    administrator set), ``identity.stale_enabled_account`` every enabled member. Without sign-in data (the read needs
    Microsoft Entra ID P1 or P2) the rules find nothing, which is not a pass. Nor is an account with no successful
    sign-in and no creation date, which Microsoft Graph leaves empty for some old accounts: it may be new or abandoned.
    """
    if snapshot is None:
        return "inputs_not_available"
    administrators: set[str] | None = None
    if rule_id == "identity.privileged_stale_account":
        gap = _admin_set_inputs_gap(snapshot, rule_id)
        if gap:
            return gap
        administrators = {
            str(row.get("principal_id") or "").lower()
            for row in _records(snapshot, _ADMIN_SET_SECTION)
            if row.get("kind") == "effective_admin" and row.get("counted")
        }
    for user in _records(snapshot, "users"):
        if user.get("enabled") is False:
            continue
        if user.get("signin_data_available") is True and (user.get("last_successful_signin_at") or user.get("created_at")):
            continue
        is_guest = str(user.get("user_type") or "").strip().lower() == "guest"
        if rule_id == _STALE_GUEST_RULE:
            relevant = is_guest
        elif administrators is not None:
            relevant = str(user.get("id") or "").lower() in administrators
        else:
            # Members: a guest is judged by identity.stale_guest, and a guest administrator by the privileged rule.
            relevant = not is_guest
        if relevant:
            return "signin_activity_unavailable"
    return None


# Rules that read the authentication method registration report -> the people whose registration they judge:
# ``everyone`` every enabled member user and every counted administrator (a report that misses a user says nothing
# about the user rule, and the attack graph may start from any of them), ``privileged`` the counted administrators who
# are not Global Administrators, ``global_admin`` the Global Administrators, ``accounts`` everyone and every enabled guest.
_REGISTRATION_REPORT_RULE_SCOPES = {
    "identity.user_mfa_not_registered": "everyone",
    "identity.privileged_mfa_not_registered": "privileged",
    "identity.global_admin_mfa_not_registered": "global_admin",
    "attack_path.no_mfa_to_tier0": "everyone",
    "identity.mfa_phone_only": "accounts",
    "identity.mfa_phone_only_unverified": "accounts",
}
REGISTRATION_REPORT_GAP_PREFIX = "registration_report_incomplete"


def _lower(value: Any) -> str:
    return str(value or "").strip().lower()


def _registration_report_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """``registration_report_incomplete:<n>`` when the registration report does not cover the people this rule judges.

    The rules read the report's rows only, so an enabled user or a counted administrator the report has no row for (or a
    row without a MFA registration answer) is never judged: an empty report would read as a pass. Every such principal
    is counted from the user list and the effective administrator set; a count above zero is a gap, not a pass.
    """
    if snapshot is None:
        return "inputs_not_available"
    scope = _REGISTRATION_REPORT_RULE_SCOPES[rule_id]
    answered: set[str] = set()
    report = _records(snapshot, "auth_method_registration_objects")
    # Whether the policy allows a registered method is part of the answer. Only a report that never had the field, in a
    # bundle of an earlier version or a sample, is judged on the registration alone.
    with_capability = any("is_mfa_capable" in row for row in report)
    for row in report:
        if isinstance(row.get("is_mfa_registered"), bool) and (
            row["is_mfa_registered"] is False or not with_capability or isinstance(row.get("is_mfa_capable"), bool)
        ):
            answered.update(key for key in (_lower(row.get("id")), _lower(row.get("user_principal_name"))) if key)
    admins = [
        row
        for row in _records(snapshot, _ADMIN_SET_SECTION)
        if row.get("kind") == "effective_admin" and row.get("counted") and row.get("principal_id") and row.get("enabled") is not False
    ]
    uncovered: set[str] = set()

    def consider(principal_id: Any, principal_name: Any) -> None:
        keys = {_lower(principal_id), _lower(principal_name)} - {""}
        if keys and not keys & answered:
            uncovered.add(_lower(principal_id) or _lower(principal_name))

    if scope in {"everyone", "accounts"}:
        for user in _records(snapshot, "users"):
            if user.get("enabled") is not False and (scope == "accounts" or _lower(user.get("user_type")) in {"", "member"}):
                consider(user.get("id"), user.get("principal_name"))
    for row in admins:
        if scope == "privileged" and row.get("global_administrator"):
            continue
        if scope == "global_admin" and not row.get("global_administrator"):
            continue
        consider(row.get("principal_id"), row.get("principal_name"))
    return f"{REGISTRATION_REPORT_GAP_PREFIX}:{len(uncovered)}" if uncovered else None


def _phone_only_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """Whether the registration report settles, for every account, that its MFA methods are not phone methods alone."""
    if gap := _registration_report_inputs_gap(snapshot, rule_id):
        return gap
    enabled: dict[str, bool] = {}
    for user in _records(snapshot, "users"):
        for key in {_lower(user.get("id")), _lower(user.get("principal_name"))} - {""}:
            enabled[key] = enabled.get(key, False) or user.get("enabled") is not False
    # A disabled account is left out of the finding, so it leaves nothing open either.
    states = [
        row.get("mfa_phone_only") for row in _records(snapshot, "auth_method_registration_objects")
        if enabled.get(_lower(row.get("id")), enabled.get(_lower(row.get("user_principal_name")), True))
    ]
    if None in states:
        # A bundle from before the method names were read.
        return "mfa_method_names_not_collected"
    undecided = states.count(sms_voice_retirement.NOT_DETERMINED)
    return f"mfa_phone_only_not_determined:{undecided}" if undecided and rule_id == "identity.mfa_phone_only" else None


_STRENGTH_SMS_VOICE_RULES = frozenset({"ca.strength_sms_voice_only", "ca.strength_sms_voice_only_unverified"})


def _strength_sms_voice_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """Every policy has to be read, and the combinations its authentication strength allows."""
    if snapshot is None:
        return "inputs_not_available"
    if any(
        record.get("source") == "conditional_access.conditionalAccessPolicies"
        and (record.get("complete") is not True or record.get("collection_limited"))
        for record in _records(snapshot, "normalization_coverage")
    ):
        return "conditional_access_policies_not_read_in_full"
    undecided = 0
    for record in _records(snapshot, "conditional_access_graph"):
        requirement = record.get("sms_voice_requirement")
        if requirement is None:
            # A bundle from before the check has no answer for a policy that asks for a strength.
            asks = (record.get("grant_controls") or {}).get("authentication_strength")
            undecided += bool(asks) and _lower(record.get("state")) == "enabled"
        else:
            undecided += requirement.get("state") == sms_voice_retirement.NOT_DETERMINED
    if undecided and rule_id == "ca.strength_sms_voice_only":
        return f"sms_voice_requirement_not_determined:{undecided}"
    return None


def _risky_signin_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """Sign-ins whose risk level is ``hidden`` (no Microsoft Entra ID P2) carry no risk detail to judge.

    The rule skips a sign-in that reports no risk, so a sample in which every sign-in hides its risk raises nothing
    and would read as a pass. ``risk_detail_hidden`` when every sampled sign-in is hidden.
    """
    if snapshot is None:
        return "inputs_not_available"
    events = _records(snapshot, "security_signin_events")
    if not events:
        return None
    for event in events:
        levels = {_lower(event.get("risk_level_aggregated")), _lower(event.get("risk_level_during_signin"))} - {""}
        if not levels or "hidden" not in levels:
            return None
    return "risk_detail_hidden"


def sharepoint_principal_domain(edge: Mapping[str, Any]) -> str | None:
    """The home domain of whoever a site permission names, or ``None`` when the row holds no address.

    A guest's sign-in name is ``name_partner.com#EXT#@tenant.onmicrosoft.com``: the domain at its end is the tenant's own.
    """
    for key in ("target_user_principal_name", "target_email", "target_name", "target_id"):
        text = _lower(edge.get(key))
        if "#ext#" in text:
            return text.split("#ext#", 1)[0].rsplit("_", 1)[-1] or "#ext#"
        if domain := text.rpartition("@")[2].strip() if "@" in text else "":
            return domain
    return None


def _sharepoint_external_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """Telling an external principal from an internal one needs an address and the tenant's own domain list."""
    if snapshot is None:
        return "inputs_not_available"
    # A group is always the tenant's own, so only a person without an address is undecided.
    if any(
        _lower(row.get("target_type")) in {"user", "siteuser"} and sharepoint_principal_domain(row) is None
        for row in _records(snapshot, "sharepoint_permission_edges")
    ):
        return "site_principal_address_not_read"
    for record in _records(snapshot, "domain_hybrid_objects"):
        if record.get("is_verified") is False:
            continue
        if any(
            "." in value and "@" not in value
            for value in (_lower(record.get(key)) for key in ("id", "domain", "name"))
        ):
            return None
    return "tenant_domains_unknown"


_SITE_OWNERSHIP_RULES = frozenset({"sharepoint.site_orphaned", "sharepoint.site_weak_ownership"})
# Rules judged from the site permission reads: ownership, broad links and external principals. No current run makes those
# reads (the reader app's certificate lists app grants there, not user sharing), so these rules judge only a bundle from a
# version that did.
_SITE_PERMISSION_RULES = _SITE_OWNERSHIP_RULES | {"sharepoint.broad_link", "sharepoint.external_principal"}
_SITE_PERMISSION_SOURCES = frozenset(
    {"sharepoint_access.sitePermissions", "sharepoint_access.sitePermissionsFanout"}
)


def _has_site_permissions(snapshot: Mapping[str, Any]) -> bool:
    return any(_records(snapshot, name) for name in ("sharepoint_site_posture_objects", "sharepoint_permission_edges"))


def _rules_not_covered(evaluations: list[dict[str, Any]], snapshot: Mapping[str, Any] | None) -> list[str]:
    """The site permission rules of a control, in a run that read no site permissions.

    No run could judge them, so they do not keep the control from a verdict on its other rules; the control names them.
    A finding, open or accepted, and a bundle whose site permissions were read in part still count.
    """
    if snapshot is None or _has_site_permissions(snapshot):
        return []
    return [
        evaluation["rule_id"] for evaluation in evaluations
        if evaluation["rule_id"] in _SITE_PERMISSION_RULES and evaluation["status"] == _NOT_ASSESSED
    ]


def _site_permission_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """A skipped or cut site permission read is not evidence of no owner, broad link or external principal."""
    if snapshot is None:
        return "inputs_not_available"
    if not _has_site_permissions(snapshot):
        return "site_permissions_not_read"
    for record in _records(snapshot, "collection_gaps"):
        if record.get("source") in _SITE_PERMISSION_SOURCES:
            return "site_permissions_not_read"
    return None


def _google_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """A clean Google rule is a pass only when the list it reads was read in full (and, for the organisation 2-step policy, known)."""
    if snapshot is None:
        return "inputs_not_available"
    state = snapshot.get("snapshot") if isinstance(snapshot.get("snapshot"), Mapping) else {}
    if rule_id == "google.org_2sv_policy_not_enforced":
        status = str(state.get("two_step_policy_status") or "unknown")
        return None if status in {"enforcing", "not_enforced", "partial"} else f"two_step_policy_{status}"
    list_name = _GOOGLE_RULE_LISTS.get((_GOOGLE_RULE_COLLECTORS.get(rule_id) or ("",))[0])
    if list_name and list_name in (state.get("truncated_sections") or []):
        return f"{list_name.split('.', 1)[1]}_truncated"
    if list_name == "google_directory.users" and not _records(snapshot, "google_users"):
        return "no_users"  # a tenant always has an administrator's account
    # A crawl read as a sample by design (the Drive files) and cut at its bound proves nothing about the files past it.
    return bounded_sample_gap(rule_id, snapshot)


_GOOGLE_DMARC_RULE_PARTS = {"google.dns_dmarc_monitor_only": "policy", "google.dns_dmarc_pct_partial": "pct"}


def _google_dmarc_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    """A domain whose DMARC record gives a tag of the rule twice was not judged by it (the run says so in a
    ``google.evidence_unknown`` finding), so a finding that is gone is not resolved."""
    if snapshot is None:
        return "inputs_not_available"
    part = _GOOGLE_DMARC_RULE_PARTS[rule_id]
    undecided = any(part in dmarc_undecided_rules(record.get("dmarc")) for record in _records(snapshot, "google_dns_posture"))
    return "dmarc_record_unreadable" if undecided else None


def _google_admin_view_only(snapshot: Mapping[str, Any] | None, rule_id: str) -> bool:
    """Whether the rule's evidence is what one administrator can see (Drive, Calendar), not the tenant's.

    Kept out of :func:`_google_inputs_gap`: run comparison can still call a finding resolved, because the later run
    looked through the same administrator's view.
    """
    state = snapshot.get("snapshot") if isinstance(snapshot, Mapping) else None
    scope = state.get("subject_scope") if isinstance(state, Mapping) else None
    return isinstance(scope, Mapping) and any(
        scope.get(collector) == "admin" for collector in _GOOGLE_RULE_COLLECTORS[rule_id]
    )


# Coverage row the intune_depth collector writes when it expanded only its first policies.
# The read is a section-scoped gap (see ``collection_gaps.section_gap_records``), listed under its section's name.
_INTUNE_ASSIGNMENT_FANOUT_SOURCES = frozenset(
    {"intune_depth.deviceConfigurationAssignments", "intune_depth.deviceConfigurationAssignmentsFanout"}
)


def intune_assignments_are_a_sample(snapshot: Mapping[str, Any] | None) -> bool:
    """Whether the assignment read covers only some of the device configuration profiles.

    The collector reads assignments one policy at a time and stops at its fan-out limit, recording a
    ``deviceConfigurationAssignmentsFanout`` gap. A profile it never expanded may well be assigned, so
    "no assignments" over a sample says nothing about the rest. The per-policy rows are checked too, for
    a bundle that carries them but no gap record; none at all means that no profile was read.
    """
    if snapshot is None:
        return False
    if any(record.get("source") in _INTUNE_ASSIGNMENT_FANOUT_SOURCES for record in _records(snapshot, "collection_gaps")):
        return True
    expanded = len(_records(snapshot, "intune_policy_assignment_objects"))
    reports = {str(record.get("source")): record for record in _records(snapshot, "normalization_coverage")}
    configurations = reports.get("intune_depth.deviceConfigurations")
    total = configurations.get("record_count") if configurations else None
    none_expanded = (reports.get("intune_depth.deviceConfigurationAssignments") or {}).get("record_count") == 0
    return bool(expanded or none_expanded) and isinstance(total, int) and not isinstance(total, bool) and expanded < total


def _intune_assignment_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """The unassigned-policy rule reads intune_depth's own policy inventory and assignment reads."""
    if snapshot is None:
        return "inputs_not_available"
    reports = {str(record.get("source")): record for record in _records(snapshot, "normalization_coverage")}
    configurations = reports.get("intune_depth.deviceConfigurations")
    if configurations is None:
        return "device_configurations_not_collected"
    if configurations.get("collection_status") != "collected" or configurations.get("complete") is not True:
        return "device_configurations_not_read_in_full"
    if not configurations.get("record_count"):
        return "no_device_configurations"
    assignments = reports.get("intune_depth.deviceConfigurationAssignments")
    if assignments is None or assignments.get("collection_status") != "collected" or assignments.get("complete") is not True:
        return "policy_assignments_not_read_in_full"
    if intune_assignments_are_a_sample(snapshot):
        return "policy_assignments_not_read_for_every_policy"
    return None


_TEAMS_FEDERATION_RULE = "teams.external_federation_open"
_SHAREPOINT_EXTERNAL_RULE = "sharepoint.external_principal"
_RISKY_SIGNIN_RULE = "security.risky_signin"
_BREAK_GLASS_RULE = "ca.break_glass_exclusion_missing"
_BREAK_GLASS_RULES = frozenset({_BREAK_GLASS_RULE, "ca.break_glass_exclusion_unverified"})

# Device rules -> the device_posture count of devices the check says nothing about. A rule is evaluated
# only when the device list was read in full, there is at least one device and no device is unknown for
# the check; a clean result over a partly unknown fleet is not a pass.
_DEVICE_UNKNOWN_FIELDS = {
    # Compliance never evaluated (unknown, missing, Configuration Manager) or still within the grace period.
    "intune.device_noncompliant": "compliance_unknown",
    "intune.device_encryption_off": "encryption_unknown",
    "intune.device_jailbroken": "jailbreak_unknown",
    "intune.device_stale_sync": "last_sync_unknown",
    "intune.device_os_end_of_life": "os_lifecycle_unknown",
}
_DEFENDER_RULE_FIELDS = {
    "intune.defender_av_off": "av_state",
    "intune.defender_realtime_protection_off": "realtime_state",
    "intune.defender_signatures_stale": "signature_state",
}
_COMPLIANCE_PLATFORM_RULE = "intune.compliance_policy_missing_platform"
_UPDATE_RING_RULES = frozenset({"intune_depth.update_ring_not_assigned", "intune_depth.update_ring_deferral_excessive"})


def _summary(snapshot: Mapping[str, Any], section: str, kind: str) -> Mapping[str, Any] | None:
    return next((row for row in _records(snapshot, section) if row.get("kind") == kind), None)


def _platform_unknown_gap(snapshot: Mapping[str, Any]) -> str | None:
    """A device without a recognised platform may belong to the platform a rule judges, and nothing else counts it."""
    summary = _summary(snapshot, endpoint_posture.DEVICE_SECTION, endpoint_posture.DEVICE_SUMMARY_KIND) or {}
    unknown = sum(
        int(row.get("count") or 0)
        for row in summary.get("os_lifecycle_unknown_reasons") or []
        if row.get("reason") in {"platform_missing", "platform_unrecognised"}
    )
    return f"platform_unknown_for_{unknown}_devices" if unknown else None


def _device_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    summary = _summary(snapshot, endpoint_posture.DEVICE_SECTION, endpoint_posture.DEVICE_SUMMARY_KIND)
    if summary is None:
        return "device_posture_not_collected"
    if summary.get("read_state") != "collected":
        return f"device_list_{summary.get('read_state')}"
    if not summary.get("device_count"):
        return "no_managed_devices"
    field = _DEVICE_UNKNOWN_FIELDS[rule_id]
    unknown = summary.get(field)
    if isinstance(unknown, int) and unknown > 0:
        return f"{field}_for_{unknown}_devices"
    if rule_id == "intune.device_os_end_of_life" and int(summary.get("os_lifecycle_not_covered") or 0) >= int(summary["device_count"]):
        # Every device is on a platform outside the table (Linux, Windows Server): no device was judged.
        return "no_devices_in_os_lifecycle_scope"
    if rule_id == "intune.device_os_end_of_life" and summary.get("os_lifecycle_edition_dependent"):
        # The Home/Pro date has passed and the Enterprise/Education date has not; osVersion does not show the edition.
        return f"os_edition_dependent_for_{summary['os_lifecycle_edition_dependent']}_devices"
    return None


def _defender_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    summary = _summary(snapshot, endpoint_posture.DEFENDER_SECTION, endpoint_posture.DEFENDER_SUMMARY_KIND)
    if summary is None:
        return "defender_state_not_collected"
    if summary.get("devices_read_state") != "collected":
        return f"device_list_{summary.get('devices_read_state')}"
    if summary.get("read_state") != "collected":
        return f"defender_state_{summary.get('read_state')}"
    if gap := _platform_unknown_gap(snapshot):
        return gap
    if not summary.get("windows_device_count"):
        return "no_windows_devices"
    unavailable = int(summary.get("state_not_reported") or 0) + int(summary.get("state_read_failed") or 0)
    if unavailable:
        return f"defender_state_unavailable_for_{unavailable}_devices"
    if summary.get("state_out_of_date"):
        return f"defender_state_out_of_date_for_{summary['state_out_of_date']}_devices"
    field = _DEFENDER_RULE_FIELDS[rule_id]
    unknown = sum(
        1
        for row in _records(snapshot, endpoint_posture.DEFENDER_SECTION)
        if row.get("kind") == endpoint_posture.DEFENDER_STATE_KIND and row.get(field) == endpoint_posture.STATE_UNKNOWN
    )
    return f"defender_{field}_unknown_for_{unknown}_devices" if unknown else None


def _compliance_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    summary = _summary(snapshot, endpoint_posture.COMPLIANCE_SECTION, endpoint_posture.COMPLIANCE_SUMMARY_KIND)
    if summary is None:
        return "compliance_policies_not_collected"
    if summary.get("policies_read_state") != "collected":
        return f"compliance_policies_{summary.get('policies_read_state')}"
    if summary.get("devices_read_state") != "collected":
        return f"device_list_{summary.get('devices_read_state')}"
    if gap := _platform_unknown_gap(snapshot):
        return gap
    platforms = [
        row
        for row in _records(snapshot, endpoint_posture.COMPLIANCE_SECTION)
        if row.get("kind") == endpoint_posture.COMPLIANCE_PLATFORM_KIND and row.get("device_count")
    ]
    if not platforms:
        return "no_managed_devices"
    for row in platforms:
        if row.get("policy_count") and not row.get("assigned_policy_count"):
            if row.get("assignments_unknown_count") or summary.get("assignments_read_state") != "collected":
                return "policy_assignments_not_read_for_every_policy"
    return None


def _update_ring_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    summary = _summary(snapshot, endpoint_posture.UPDATE_SECTION, endpoint_posture.UPDATE_SUMMARY_KIND)
    if summary is None:
        return "update_management_not_collected"
    if summary.get("rings_read_state") != "collected":
        return f"update_rings_{summary.get('rings_read_state')}"
    if summary.get("ring_count") and summary.get("ring_assignments_read_state") != "collected":
        return f"ring_assignments_{summary.get('ring_assignments_read_state')}"
    if summary.get("rings_with_unknown_assignments"):
        return "ring_assignments_not_read_for_every_ring"
    if rule_id == "intune_depth.update_ring_not_assigned":
        if not summary.get("rings_assigned") and summary.get("update_profiles_gap"):
            # The beta update profile lists were refused or cut, so "no profile is assigned" was not established.
            return str(summary["update_profiles_gap"])
        if summary.get("devices_read_state") != "collected":
            return f"device_list_{summary.get('devices_read_state')}"
        if not summary.get("windows_device_count"):
            return "no_windows_devices"
        if not summary.get("rings_assigned") and (summary.get("profiles_assigned") or summary.get("windows_comanaged_device_count")):
            # Updates may be managed through an update profile or Configuration Manager: no ring is not no management.
            return "update_managed_by_other_means"
    elif not summary.get("rings_assigned"):
        return "no_assigned_update_ring"
    assigned = [
        row
        for row in _records(snapshot, endpoint_posture.UPDATE_SECTION)
        if row.get("kind") == endpoint_posture.UPDATE_RING_KIND and row.get("assigned") is True
    ]
    if rule_id != "intune_depth.update_ring_not_assigned" and any(not endpoint_posture.ring_settings_known(row) for row in assigned):
        return "ring_settings_not_returned"
    # An assigned ring shows that updates are automatic only when it installs them by itself.
    gaps = {endpoint_posture.ring_automatic_update_gap(row) for row in assigned}
    return next((gap for gap in (endpoint_posture.RING_NOTIFIES_ONLY, endpoint_posture.RING_MODE_UNKNOWN) if gap in gaps), None)


def _teams_federation_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """Open federation means federation allowed with no allow list, so the allow list must have been read."""
    if snapshot is None:
        return "inputs_not_available"
    rows = [row for row in _records(snapshot, "teams_policy_objects") if row.get("source_name") == "tenantFederationConfiguration"]
    if not rows:
        return "federation_configuration_not_collected"
    for row in rows:
        federated = row.get("allow_federated_users")
        # A value that is not a boolean (a string, a number) is not a reading of the setting.
        if not isinstance(federated, bool):
            return "federation_setting_not_read"
        if federated is True and row.get("allowed_domains_state") in (None, FEDERATION_UNKNOWN):
            return "federation_allow_list_not_read"
        # User-level external access policies may replace the organisation-wide list, and they are not read. Only a switch
        # that was read as off rules that out, as the value rule for MS.TEAMS.2.1 has it.
        if row.get("customize_federation") is not False:
            return "federation_user_policies_not_read"
    return None


def _break_glass_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str = _BREAK_GLASS_RULE) -> str | None:
    """The emergency-access check needs accounts to look for: the operator's list or an inference.

    A policy that excludes the accounts only through a group whose members were not read leaves the missing-exclusion
    rule without evidence either way, so it is not a pass (the unverified rule names the policies). Nor is it a pass while
    an enabled rule of a Conditional Access policy plan may apply to the accounts: plan rules are not judged, so only a run
    that read that none is enabled is clear. A run from before the plans were read shows nothing about them.
    """
    if snapshot is None:
        return "inputs_not_available"
    # No assessment record means the run holds no Conditional Access policy; a plan rule can apply all the same.
    for record in _records(snapshot, break_glass.SECTION):
        if record.get("state") == break_glass.STATE_NO_ACCOUNTS:
            return "break_glass_accounts_not_identified"
        if record.get("state") == break_glass.STATE_UNRESOLVED:
            return "break_glass_accounts_unresolved"
        if rule_id == _BREAK_GLASS_RULE and int(record.get("policies_exclusion_unverified") or 0) > 0:
            return "break_glass_exclusion_unverified"
    # Every verdict on the policies carries the same reading of the plans.
    verdicts = {record.get("control"): record for record in _records(snapshot, _IDENTITY_CONTROL_SECTION)}
    return clear_reason((verdicts.get(CONTROL_EFFECTIVE_MFA) or {}).get("policy_plans"))


_SERVICE_ISSUE_RULE = "service_health.active_service_issue"
# ``serviceHealthStatus`` values of Microsoft Graph, lower-cased, that close an issue. Every other one leaves it open.
_CLOSED_SERVICE_ISSUE_STATUSES = frozenset(
    {
        "serviceoperational", "servicerestored", "falsepositive", "resolved", "resolvedexternal", "mitigated",
        "mitigatedexternal", "postincidentreviewpublished", "investigationsuspended",
    }
)
_UNREAD_SERVICE_ISSUE_STATUSES = frozenset({"", "unknownfuturevalue"})


def service_issue_active(issue: Mapping[str, Any]) -> bool:
    return _lower(issue.get("status")) not in _CLOSED_SERVICE_ISSUE_STATUSES | _UNREAD_SERVICE_ISSUE_STATUSES


def _service_issue_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    if any(
        row.get("source_name") == "serviceIssues" and _lower(row.get("status")) in _UNREAD_SERVICE_ISSUE_STATUSES
        for row in _records(snapshot, "service_health_objects")
    ):
        return "service_issue_status_not_returned"
    return None


_BREACH_DOMAIN_RULES = frozenset({"breach.domain_added_recent", "breach.domain_federation_changed"})


def _breach_domain_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    """Why the breach domain rules cannot be judged: the ``breachAudits`` read was absent, failed or partial.

    Its own state decides, not the security collector's: a sign-in or directory-audit rule keeps reading the collector
    status, while a vanished domain finding is only resolved when the filtered audit read came back whole.
    """
    if snapshot is None:
        return "inputs_not_available"
    window = next((row for row in _records(snapshot, "breach_audit_events") if row.get("kind") == "breach_audit_window"), None)
    if window is None:
        return "breach_audit_not_collected"
    state = str(window.get("state") or "")
    return None if state == "read" else f"breach_audit_{state or 'unknown'}"


_GUEST_INVITE_RULE = "external_identity.broad_guest_invite_policy"
_ADMIN_CONSENT_RULE = "consent_policy.admin_consent_workflow_disabled"
_CIS_V8_CONSENT_REVIEW_RULE = "consent_policy.cis_v8_admin_consent_safeguards_missing"
_LIFETIME_CAP_RULE = "consent_policy.app_password_lifetime_not_capped"
# ``allowInvitesFrom``, lower-cased: the settings that let more people invite guests than the Guest Inviter role needs.
BROAD_GUEST_INVITE_SETTINGS = frozenset({"everyone", "everyoneandguestinviters", "adminsguestinvitersandallmembers"})
_LIMITED_GUEST_INVITE_SETTINGS = frozenset({"none", "adminsandguestinviters"})


def cis_v8_admin_consent_review(record: Mapping[str, Any]) -> bool | None:
    """Whether an enabled workflow sends notifications and has a selected reviewer."""
    enabled = record.get("is_enabled")
    if enabled is False:
        # The disabled-workflow rule covers this failure for both versions.
        return True
    if enabled is not True:
        return None
    notify = record.get("notify_reviewers")
    count = record.get("reviewer_count")
    count_known = type(count) is int and count >= 0
    if notify is False or (count_known and count == 0):
        return False
    return True if notify is True and count_known else None


def _admin_consent_evidence(rule_id: str, snapshot: Mapping[str, Any] | None) -> tuple[bool | None, str | None]:
    records = [row for row in _records(snapshot, "consent_policy_objects") if row.get("source_name") == "adminConsentRequestPolicy"]
    if rule_id == _ADMIN_CONSENT_RULE:
        verdicts = [record.get("is_enabled") for record in records]
        missing = "inputs_not_available" if snapshot is None else "admin_consent_setting_not_read"
    else:
        verdicts = [cis_v8_admin_consent_review(record) for record in records]
        missing = "admin_consent_review_settings_not_read"
    if any(verdict is False for verdict in verdicts):
        return False, None
    if verdicts and all(verdict is True for verdict in verdicts):
        return True, None
    return None, missing


def _user_consent_evidence(rule_id: str, snapshot: Mapping[str, Any] | None) -> tuple[bool | None, str | None]:
    if snapshot is None:
        return None, "inputs_not_available"
    verdicts = [row.get("verdict") for row in _records(snapshot, _IDENTITY_CONTROL_SECTION) if row.get("control") == CONTROL_USER_CONSENT]
    if _USER_CONSENT_BREACH_VERDICTS[rule_id] in verdicts:
        return False, None
    if verdicts and all(verdict in ("restricted", "limited", "unrestricted") for verdict in verdicts):
        return True, None
    return None, "verdict_unknown:user_consent" if verdicts else "verdict_not_collected:user_consent"


# The field of an inbox rule each check reads.
_INBOX_RULE_FIELDS = {
    "mailbox_forwarding.external_inbox_rule": "forwards_externally",
    "mailbox_forwarding.hide_from_user": "hide_from_user",
}


def _inbox_rule_inputs_gap(rule_id: str, snapshot: Mapping[str, Any] | None) -> str | None:
    """An inbox rule that may forward or hide mail, for all that was read. An empty section is left out of the snapshot,
    so the collector ledger says whether the rules were read at all."""
    if snapshot is None:
        return "inputs_not_available"
    field = _INBOX_RULE_FIELDS[rule_id]
    open_rules = [row for row in _records(snapshot, "inbox_rule_objects")
                  if row.get("is_enabled") is not False and (row.get(field) or row.get(f"{field}_state") == "unknown")]
    unread = sum(1 for row in open_rules if type(row.get("is_enabled")) is not bool)
    if unread:
        return f"inbox_rule_state_not_read:{unread}"
    unknown = sum(1 for row in open_rules if not row.get(field))
    if not unknown:
        return None
    return f"{'inbox_rule_folder_not_read' if field == 'hide_from_user' else 'inbox_rule_recipient_not_read'}:{unknown}"


def _lifetime_cap_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    for record in _records(snapshot, "consent_policy_objects"):
        if record.get("source_name") != "defaultAppManagementPolicy" or not record.get("lifetime_cap"):
            continue
        if record["lifetime_cap"] != "unknown":
            return None
        reason = record.get("lifetime_cap_reason")
        return reason if reason == APP_POLICY_NOT_READ else f"app_password_lifetime_unknown:{reason}"
    return APP_POLICY_NOT_READ


def _guest_invite_evidence(snapshot: Mapping[str, Any] | None) -> tuple[bool | None, str | None]:
    if snapshot is None:
        return None, "inputs_not_available"
    values = {
        _lower(row.get("allow_invites_from"))
        for row in _records(snapshot, "external_identity_objects")
        if row.get("source_name") == "authorizationPolicy"
    }
    if values & BROAD_GUEST_INVITE_SETTINGS:
        return False, None
    if values and values <= _LIMITED_GUEST_INVITE_SETTINGS:
        return True, None
    return None, "guest_invite_setting_not_read"


_STANDING_PRIVILEGE_RULE = "identity_governance.standing_privilege_only"
_SCHEDULES_NOT_READ = "role_schedules_not_read_in_full"
_PERMANENT_EXPIRATION = "noexpiration"
_TIME_BOUND_EXPIRATIONS = frozenset({"afterdatetime", "afterduration"})


def standing_privileged_assignments(snapshot: Mapping[str, Any]) -> tuple[list[tuple[str, dict[str, Any]]], str | None]:
    """The permanent tenant-wide assignments of tier-0 roles as ``(role name, schedule)``, and why others are undecided.

    Left out: a time-bound or activated assignment, one limited to an administrative unit, an emergency-access account
    the operator listed, and a service principal, which Privileged Identity Management cannot make eligible
    (``identity.service_principal_privileged_role`` reports it). A group without a standing member is undecided: its
    members may be eligible through PIM for Groups, which the run does not read.
    """
    tier0 = {template.lower(): name for template, (name, _weight) in TIER0_ROLE_TEMPLATES.items()}
    tier0_names = {name.lower() for name in tier0.values()}
    for role in _records(snapshot, "role_definitions"):
        if _lower(role.get("display_name")) in tier0_names:
            tier0.setdefault(_lower(role.get("id")), str(role["display_name"]))
    left_out = {_lower(row.get("id")) for row in _records(snapshot, "service_principals")}
    for row in _records(snapshot, break_glass.SECTION):
        left_out.update(_lower(item) for item in row.get("operator_account_ids") or [])
    empty_groups = {
        _lower(row.get("principal_id"))
        for row in _records(snapshot, _ADMIN_SET_SECTION)
        if row.get("principal_type") == "group" and not row.get("expanded_member_count")
    }
    permanent: list[tuple[str, dict[str, Any]]] = []
    undecided: str | None = None
    schedules = [row for row in _records(snapshot, "governance_objects") if row.get("kind") == "role_assignment_schedule"]
    if not schedules:
        # Every tenant has a Global Administrator, so an empty list is not an answer.
        undecided = "role_assignment_schedules_not_returned"
    for row in schedules:
        role, principal = _lower(row.get("role_definition_id")), _lower(row.get("principal_id"))
        if not role or not principal:
            undecided = undecided or "role_assignment_schedule_incomplete"
            continue
        if role not in tier0 or principal in left_out or str(row.get("directory_scope_id") or "/") != "/":
            continue
        expiration = _lower(row.get("expiration_type"))
        if _lower(row.get("assignment_type")) == "activated" or expiration in _TIME_BOUND_EXPIRATIONS:
            continue
        if expiration != _PERMANENT_EXPIRATION:
            undecided = undecided or "role_assignment_end_date_not_read"
        elif principal in empty_groups:
            undecided = undecided or "role_group_members_not_known"
        else:
            permanent.append((tier0[role], row))
    return permanent, undecided


_APP_CONSENT_RULE = "app_consent.high_privilege"
# The app role id Graph writes for an assignment that carries no role.
_NO_APP_ROLE = "00000000-0000-0000-0000-000000000000"


def is_application_permission(row: Mapping[str, Any]) -> bool:
    """Whether an ``application_consents`` row is an app role that a service principal holds."""
    return (
        row.get("source_name") == "servicePrincipalAppRoleAssignments"
        and _lower(row.get("principal_type")) in {"", "serviceprincipal"}
        and _lower(row.get("app_role_id")) != _NO_APP_ROLE
    )


def application_permission_name(row: Mapping[str, Any]) -> str | None:
    """The name of an assigned app role. Graph lists the role id alone; the collector adds the name when it can."""
    return str(row.get("app_role_value") or "") or GRAPH_APP_ROLE_IDS.get(_lower(row.get("app_role_id")))


def _app_consent_inputs_gap(snapshot: Mapping[str, Any] | None) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    for row in _records(snapshot, "application_consents"):
        if is_application_permission(row):
            if application_permission_name(row) is None:
                return "application_permission_not_identified"
        elif row.get("source_name") in (None, "oauth2PermissionGrants") and row.get("owner_count") is None:
            return "consent_client_owners_not_read"
    return None


# Rule -> the setting of the default cross-tenant policy it judges.
_CROSS_TENANT_DEFAULT_RULES = {
    "cross_tenant_access.default_b2b_collaboration_inbound_open": "b2b_collaboration_inbound_access",
    "cross_tenant_access.default_b2b_collaboration_outbound_open": "b2b_collaboration_outbound_access",
    "cross_tenant_access.default_b2b_direct_connect_inbound_open": "b2b_direct_connect_inbound_access",
    "cross_tenant_access.default_b2b_direct_connect_outbound_open": "b2b_direct_connect_outbound_access",
}
_CROSS_TENANT_CONSENT_RULES = {
    "cross_tenant_access.auto_user_consent_inbound_enabled": "automatic_user_consent_inbound_allowed",
    "cross_tenant_access.auto_user_consent_outbound_enabled": "automatic_user_consent_outbound_allowed",
}
_CROSS_TENANT_PARTNER_RULE = "cross_tenant_access.partner_inbound_no_mfa"


def _cross_tenant_access_gap(record: Mapping[str, Any], key: str) -> str | None:
    """``blocked`` counts only with the targets it was read with: a block of one application leaves the others open."""
    access = _lower(record.get(key))
    if access == "scoped":
        return "cross_tenant_access_scoped"
    if access not in {"allowed", "blocked"}:
        return "cross_tenant_access_not_read"
    if access == "blocked" and not record.get(f"{key}_scope"):
        return "cross_tenant_access_targets_not_recorded"
    return None


def _cross_tenant_inputs_gap(snapshot: Mapping[str, Any] | None, rule_id: str) -> str | None:
    if snapshot is None:
        return "inputs_not_available"
    if rule_id == _CROSS_TENANT_PARTNER_RULE:
        for record in _records(snapshot, "cross_tenant_partner_objects"):
            if record.get("is_service_provider"):
                continue
            gap = _cross_tenant_access_gap(record, "b2b_direct_connect_inbound_access")
            if gap in {None, "cross_tenant_access_scoped"}:
                blocked = _lower(record.get("b2b_direct_connect_inbound_access")) == "blocked"
                gap = None if blocked or isinstance(record.get("inbound_trust_mfa_accepted"), bool) else "partner_mfa_trust_not_read"
            if gap:
                return gap
        return None
    records = _records(snapshot, "cross_tenant_default_objects")
    if not records:
        return "cross_tenant_default_policy_not_read"
    if rule_id in _CROSS_TENANT_CONSENT_RULES:
        flag = _CROSS_TENANT_CONSENT_RULES[rule_id]
        return None if all(isinstance(record.get(flag), bool) for record in records) else "automatic_user_consent_not_read"
    key = _CROSS_TENANT_DEFAULT_RULES[rule_id]
    return next((gap for record in records if (gap := _cross_tenant_access_gap(record, key))), None)


def _inputs_gap(
    rule_id: str, snapshot: Mapping[str, Any] | None, *, registration_gaps: dict[str, str | None] | None = None,
) -> str | None:
    """Why a rule's inputs were absent, or ``None`` when the evidence it reads is present."""
    namespace = rule_id.split(".", 1)[0]
    if rule_id in _BREACH_DOMAIN_RULES:
        return _breach_domain_inputs_gap(snapshot)
    if rule_id == "intune_depth.policies_without_assignments":
        return _intune_assignment_inputs_gap(snapshot)
    if rule_id in SETTING_RULES:
        return setting_inputs_gap(rule_id, snapshot)
    if rule_id == _TEAMS_FEDERATION_RULE:
        return _teams_federation_inputs_gap(snapshot)
    if rule_id == _APP_CONSENT_RULE:
        return _app_consent_inputs_gap(snapshot)
    if rule_id == _SERVICE_ISSUE_RULE:
        return _service_issue_inputs_gap(snapshot)
    if rule_id == _GUEST_INVITE_RULE:
        return _guest_invite_evidence(snapshot)[1]
    if rule_id in (_ADMIN_CONSENT_RULE, _CIS_V8_CONSENT_REVIEW_RULE):
        return _admin_consent_evidence(rule_id, snapshot)[1]
    if rule_id in _USER_CONSENT_BREACH_VERDICTS:
        return _user_consent_evidence(rule_id, snapshot)[1]
    if rule_id in _INBOX_RULE_FIELDS:
        return _inbox_rule_inputs_gap(rule_id, snapshot)
    if rule_id == _LIFETIME_CAP_RULE:
        return _lifetime_cap_inputs_gap(snapshot)
    if rule_id == _STANDING_PRIVILEGE_RULE:
        if snapshot is None:
            return "inputs_not_available"
        permanent, undecided = standing_privileged_assignments(snapshot)
        # The finding builder stays silent on permanent assignments only when a schedule read was not complete.
        return _SCHEDULES_NOT_READ if permanent else undecided
    if rule_id == "secure_score.low_overall":
        if snapshot is None:
            return "inputs_not_available"
        return None if latest_secure_score(snapshot) else "secure_score_not_returned"
    if rule_id in exchange_protection.MAIL_FLOW_RULES:
        return exchange_protection.mail_flow_inputs_gap(rule_id, snapshot)
    if rule_id in {*_CROSS_TENANT_DEFAULT_RULES, *_CROSS_TENANT_CONSENT_RULES, _CROSS_TENANT_PARTNER_RULE}:
        return _cross_tenant_inputs_gap(snapshot, rule_id)
    if rule_id in _BREAK_GLASS_RULES:
        return _break_glass_inputs_gap(snapshot, rule_id)
    if rule_id in _DEVICE_UNKNOWN_FIELDS:
        return _device_inputs_gap(snapshot, rule_id)
    if rule_id in _DEFENDER_RULE_FIELDS:
        return _defender_inputs_gap(snapshot, rule_id)
    if rule_id == _COMPLIANCE_PLATFORM_RULE:
        return _compliance_inputs_gap(snapshot)
    if rule_id in _UPDATE_RING_RULES:
        return _update_ring_inputs_gap(snapshot, rule_id)
    if rule_id in exchange_protection.RULES:
        return exchange_protection.inputs_gap(rule_id, snapshot)
    if rule_id in _RULE_VERDICT_CONTROLS:
        return _verdict_inputs_gap(snapshot, rule_id)
    if rule_id in _SIGNIN_ACTIVITY_RULES:
        return _signin_inputs_gap(snapshot, rule_id)
    if rule_id in _STRENGTH_SMS_VOICE_RULES:
        return _strength_sms_voice_inputs_gap(snapshot, rule_id)
    phone_only = rule_id.startswith("identity.mfa_phone_only")
    if phone_only or rule_id in _REGISTRATION_REPORT_RULE_SCOPES:
        if registration_gaps is not None and rule_id in registration_gaps:
            return registration_gaps[rule_id]
        if phone_only:
            gap = _phone_only_inputs_gap(snapshot, rule_id)
        else:
            admin_gap = _admin_set_inputs_gap(snapshot, rule_id) if rule_id in _ADMIN_SET_RULES else None
            gap = admin_gap or _registration_report_inputs_gap(snapshot, rule_id)
        if registration_gaps is not None:
            registration_gaps[rule_id] = gap
        return gap
    if rule_id in _ADMIN_SET_RULES:
        return _admin_set_inputs_gap(snapshot, rule_id)
    if rule_id in _SITE_PERMISSION_RULES and (gap := _site_permission_inputs_gap(snapshot)):
        return gap
    if rule_id in _SITE_OWNERSHIP_RULES:
        return None
    if rule_id == _SHAREPOINT_EXTERNAL_RULE:
        return _sharepoint_external_inputs_gap(snapshot)
    if rule_id == _RISKY_SIGNIN_RULE:
        return _risky_signin_inputs_gap(snapshot) or bounded_sample_gap(rule_id, snapshot)
    if rule_id in _GOOGLE_DMARC_RULE_PARTS:
        return _google_dmarc_inputs_gap(snapshot, rule_id)
    if rule_id.startswith(("google.dns_spf_", "google.dns_dkim_")):
        # Of an alias domain only the DMARC record is read.
        domains = _records(snapshot, "google_dns_posture")
        return "no_domain_records" if domains and all(record.get("alias") is True for record in domains) else None
    if rule_id in _GOOGLE_RULE_COLLECTORS:
        return _google_inputs_gap(snapshot, rule_id)
    if rule_id in _DETECTION_RULE_SIGNALS:
        return _detection_inputs_gap(snapshot, rule_id)
    if namespace == "dns_posture":
        return _dns_inputs_gap(snapshot, rule_id)
    if rule_id.startswith("exposure."):
        return _public_footprint_inputs_gap(snapshot)
    # Event-log rules (security.*) judge the newest events only; a log cut at its sample bound is not_assessed.
    return bounded_sample_gap(rule_id, snapshot)


def _attack_route_gaps(
    snapshot: Mapping[str, Any], *, now: datetime | None = None, attack_graph: Mapping[str, Any] | None = None
) -> dict[str, str]:
    """Attack-path rules whose graph holds a route that raised no finding of the rule (rated medium or low, not listed, or
    reported under another rule). The route exists, so the absence of a finding is not a pass."""
    summary = (attack_graph or analyze_attack_graph(dict(snapshot), now=now))["summary"]
    return {row["rule_id"]: f"attack_routes_without_finding:{row['count']}" for row in summary["routes_without_finding"]}


def rule_inputs_gap(rule_id: str, snapshot: Mapping[str, Any] | None) -> str | None:
    """Why ``rule_id`` cannot be judged from ``snapshot`` (a run's normalized sections), or ``None``.

    This is the input check baseline alignment applies before it lets a rule read ``pass``: a verdict
    that is ``unknown``, an administrator set that is not ``complete``, sign-in data that was not
    collected. Run comparison and the gates use it so that a finding that vanished because its inputs
    went missing is never called resolved.
    """
    gap = _inputs_gap(rule_id, snapshot)
    if gap is None and rule_id.startswith("attack_path."):
        return "inputs_not_available" if snapshot is None else _attack_route_gaps(snapshot).get(rule_id)
    return gap


def _saved_rule_evidence(
    rule_id: str, snapshot: Mapping[str, Any] | None
) -> tuple[bool | None, str | None] | None:
    """Verdicts that can be recovered when a saved bundle lacks the corresponding finding."""
    if rule_id == CIS_V8_GLOBAL_ADMIN_COUNT_RULE:
        users, gap = cis_v8_global_admin_users(snapshot)
        if cis_v8_global_admin_count_outside_range(len(users), gap):
            return False, gap
        return (None, gap) if gap else (True, None)
    if rule_id in (_ADMIN_CONSENT_RULE, _CIS_V8_CONSENT_REVIEW_RULE):
        return _admin_consent_evidence(rule_id, snapshot)
    if rule_id in _USER_CONSENT_BREACH_VERDICTS:
        return _user_consent_evidence(rule_id, snapshot)
    if rule_id == _GUEST_INVITE_RULE:
        return _guest_invite_evidence(snapshot)
    if rule_id in _CIS_V8_STRENGTH_RULES.values():
        gap = _verdict_inputs_gap(snapshot, rule_id)
        if gap:
            return None, gap
        control, = _RULE_VERDICT_CONTROLS[rule_id]
        record = next(row for row in reversed(_records(snapshot, _IDENTITY_CONTROL_SECTION)) if row.get("control") == control)
        return record.get("verdict") == VERDICT_ENFORCED, None
    return None


def _rule_evaluation(
    rule_id: str,
    open_by_rule: Mapping[str, list[str]],
    accepted_by_rule: Mapping[str, list[str]],
    complete_collectors: set[str],
    snapshot: Mapping[str, Any] | None = None,
    not_applicable_collectors: set[str] | None = None,
    licence_limited_collectors: Collection[str] = (),
    unevaluated: Mapping[str, str] | None = None,
    *,
    framework: str | None = None,
    registration_gaps: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Status of one rule. ``pass`` needs the rule to have been evaluated, not just no finding.

    A waiver accepts the findings that were raised. What the rule could not judge stays open, so ``accepted_risk`` is
    ``evaluated`` only when the rule's evidence was complete, and gives the ``reason`` when it was not.

    ``licence_limited_collectors`` are collectors that are partial only because a licence refused a gated section
    (see ``_licence_limited_collectors``): ``identity`` then counts as complete, and ``identity_governance`` as not
    applicable. The sign-in rules, which read the refused section, are then judged on their inputs: they read
    ``not_assessed`` with ``signin_activity_unavailable`` for an account that has no sign-in data. ``unevaluated`` maps a
    rule to a reason it could not be judged that the findings themselves give (a Google check whose evidence
    Google did not return).
    """
    if open_by_rule.get(rule_id):
        return {"rule_id": rule_id, "status": "fail", "evaluated": True}
    accepted = bool(accepted_by_rule.get(rule_id))
    saved = _saved_rule_evidence(rule_id, snapshot)
    if saved is not None and saved[0] is False and not accepted:
        return {"rule_id": rule_id, "status": "fail", "evaluated": True}
    collectors = rule_evidence_collectors(rule_id)
    complete_for_rule = set(complete_collectors)
    not_applicable_for_rule = set(not_applicable_collectors or ())
    if "identity" in licence_limited_collectors:
        complete_for_rule.add("identity")
    if "identity_governance" in licence_limited_collectors:
        not_applicable_for_rule.add("identity_governance")
    evaluated_status = "pass"
    if rule_id in CIS_V8_SHARING_RULES or (framework == "cis_m365_v8" and rule_id == EXTERNAL_SHARING_RULE):
        # An older run may have saved these inputs before the v8 rules and thresholds existed.
        verdict, reason = cis_v8_sharing_verdict(rule_id, snapshot)
        if verdict is False:
            evaluated_status = "fail"
    elif rule_id in INPUT_JUDGED_RULES:
        reason = _inputs_gap(rule_id, snapshot, registration_gaps=registration_gaps)
    elif not collectors:
        reason = "no_collector_mapping"
    else:
        incomplete = unmet_rule_collectors(rule_id, complete=complete_for_rule, not_applicable=not_applicable_for_rule)
        if incomplete:
            reason = f"collector_not_complete:{','.join(incomplete)}"
        elif saved is not None:
            reason = saved[1]
        else:
            reason = _inputs_gap(rule_id, snapshot, registration_gaps=registration_gaps)
    if accepted and rule_id == _STANDING_PRIVILEGE_RULE and reason == _SCHEDULES_NOT_READ and snapshot is not None:
        # The assignments that were found are the accepted finding itself, not a sign of a cut read.
        reason = standing_privileged_assignments(snapshot)[1]
    if reason is None and "identity" in licence_limited_collectors and rule_id in _SIGNIN_ACTIVITY_RULES:
        # The sign-in read itself was refused (no Microsoft Entra ID P1): even a tenant with no account to judge
        # has no sign-in data, so a stale-account rule is never a pass here.
        reason = "signin_activity_unavailable"
    if reason is None and rule_id in _GOOGLE_RULE_COLLECTORS and _google_admin_view_only(snapshot, rule_id):
        reason = "subject_scoped"
    if reason is None and unevaluated:
        reason = unevaluated.get(rule_id)
    if reason is not None:
        return {"rule_id": rule_id, "status": "accepted_risk" if accepted else _NOT_ASSESSED, "evaluated": False, "reason": reason}
    return {"rule_id": rule_id, "status": "accepted_risk" if accepted else evaluated_status, "evaluated": True}


def _control_status(rule_statuses: list[str]) -> str:
    if "fail" in rule_statuses:
        return "fail"
    if "accepted_risk" in rule_statuses:
        return "accepted_risk"
    if rule_statuses and all(status == "pass" for status in rule_statuses):
        return "pass"
    return _NOT_ASSESSED


def _bundle_platform(
    snapshot: Mapping[str, Any] | None,
    findings: list[dict[str, Any]] | None = None,
    coverage_ledger: list[dict[str, Any]] | None = None,
) -> str:
    """``google_workspace`` for a Google Workspace bundle, else ``""`` (Microsoft 365).

    The snapshot says which platform it is; failing that, a Google collector in the coverage ledger or a Google
    finding does.
    """
    state = snapshot.get("snapshot") if isinstance(snapshot, Mapping) else None
    if isinstance(state, Mapping) and state.get("platform"):
        return str(state["platform"])
    if any(str(row.get("collector") or "").startswith("google_") for row in coverage_ledger or [] if isinstance(row, Mapping)):
        return GOOGLE_PLATFORM
    if any(str(row.get("rule_id") or "").startswith("google.") for row in findings or [] if isinstance(row, Mapping)):
        return GOOGLE_PLATFORM
    return ""


def _platform_rules(
    rules_by_requirement: Mapping[str, Collection[str]], platform: str, shipped: bool
) -> dict[str, set[str]]:
    """The rules a Cyber Essentials section may list for this bundle's platform.

    A Google Workspace bundle lists only Google rules and a Microsoft 365 bundle only Microsoft ones: a Microsoft rule
    on a Google tenant reads ``not_assessed`` for a collector the run never had, and counts as a mapped rule that
    could never be evaluated. Google rules carry no mapping of their own in ``configs/control-mappings.json`` (they
    are mapped in ``auditex.google_workspace.findings``); their requirements come from
    ``_cyber_essentials_confidence``, so a Google rule that ran clean still appears, as evaluated.
    """
    google = platform == GOOGLE_PLATFORM
    rows: dict[str, set[str]] = {
        requirement: {rule for rule in rules if rule.startswith("google.") == google}
        for requirement, rules in rules_by_requirement.items()
    }
    if google and shipped:
        for rule_id, requirements in _shipped_cyber_essentials_confidence().items():
            if rule_id in _GOOGLE_RULE_COLLECTORS:
                for requirement in requirements:
                    rows.setdefault(requirement, set()).add(rule_id)
    return {requirement: rules for requirement, rules in rows.items() if rules}


def _findings_unevaluated_rules(findings: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Rules a ``google.evidence_unknown`` finding says Google returned no usable evidence for.

    A waiver accepts the gap; it does not supply the evidence, so the finding counts whatever its status.
    """
    reasons: dict[str, str] = {}
    for finding in findings:
        if finding.get("rule_id") != "google.evidence_unknown":
            continue
        returned = finding.get("returned_value")
        returned = returned if isinstance(returned, Mapping) else {}
        for rule_id in returned.get("rules_not_evaluated") or []:
            reasons.setdefault(str(rule_id), f"evidence_not_returned:{returned.get('check') or returned.get('field') or 'unknown'}")
    return reasons


def build_baseline_alignment(
    findings: list[dict[str, Any]],
    *,
    normalized_snapshot: Mapping[str, Any] | None = None,
    coverage_ledger: list[dict[str, Any]] | None = None,
    mappings: Mapping[str, Mapping[str, list[str]]] | None = None,
    breach_window: int = DEFAULT_WINDOW_DAYS,
    breach_as_of: datetime | None = None,
    attack_graph: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Per-framework control status plus Secure Score reconciliation.

    A control is ``fail`` when any mapped rule has an open finding,
    ``accepted_risk`` when the only findings are waived, ``pass`` when every
    mapped rule was evaluated (its collectors completed and its inputs were
    present) without a finding, and ``not_assessed`` otherwise. Rules no current
    run can judge are named in ``rules_not_covered`` and do not decide. Each rule status
    says whether the rule was ``evaluated`` and, if not, the ``reason``. Findings
    with no ``rule_id`` cannot reach a control and are counted in
    ``unmapped_findings``.
    """
    mapping_rows = mappings if mappings is not None else _shipped_control_mappings()
    all_open_by_rule, all_accepted_by_rule = _open_findings_by_rule(findings)
    exemptions = _threshold_exemptions(findings)
    external_sharing_findings = {
        str(row.get("id") or "") for row in findings if row.get("rule_id") == EXTERNAL_SHARING_RULE
    }
    if external_sharing_findings and cis_v8_sharing_verdict(EXTERNAL_SHARING_RULE, normalized_snapshot)[0] is not False:
        # Older findings have no v8 threshold. Recheck the capability before treating them as v8 failures.
        exemptions.setdefault("cis_m365_v8", set()).update(external_sharing_findings)
    complete = _complete_collectors(coverage_ledger)
    not_applicable = _not_applicable_collectors(coverage_ledger)
    licence_limited = _licence_limited_collectors(coverage_ledger)
    platform = _bundle_platform(normalized_snapshot, findings, coverage_ledger)
    unevaluated = _findings_unevaluated_rules(findings)
    if platform != GOOGLE_PLATFORM and any(
        rule_id.startswith("breach.") and not unmet_rule_collectors(rule_id, complete=complete)
        for rule_id in mapping_rows
    ):
        # A collector can complete even if an optional breach read failed or covered too short an interval.
        snapshot = dict(normalized_snapshot or {})
        now = breach_as_of or datetime.now(UTC)
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        for check in coverage_checks("m365"):
            gaps, partials = check(snapshot, window_days=breach_window, now=now)
            unevaluated.update({**partials, **gaps})
    if platform != GOOGLE_PLATFORM and normalized_snapshot is not None:
        unevaluated.update(_attack_route_gaps(normalized_snapshot, now=breach_as_of, attack_graph=attack_graph))
    basis_requirements = _shipped_verdict_basis_requirements() if mappings is None else {}

    # Registration gaps depend only on the rule and this snapshot. Each framework still decides findings,
    # waivers and basis requirements independently and receives its own rule status dict.
    registration_gaps: dict[str, str | None] = {}
    frameworks: dict[str, Any] = {}
    for framework in BASELINE_FRAMEWORK_KEYS:
        # A finding that did not breach this framework's own bound is not an open finding for it.
        open_by_rule, accepted_by_rule = (
            _open_findings_by_rule(findings, exempt_ids=exemptions[framework])
            if exemptions.get(framework)
            else (all_open_by_rule, all_accepted_by_rule)
        )
        rules_by_control: dict[str, set[str]] = defaultdict(set)
        for rule_id, mapping in mapping_rows.items():
            for control_id in mapping.get(framework) or []:
                rules_by_control[str(control_id)].add(rule_id)
        for finding in findings:
            framework_mappings = finding.get("framework_mappings")
            rule_id = str(finding.get("rule_id") or "")
            if rule_id and isinstance(framework_mappings, Mapping):
                for control_id in framework_mappings.get(framework) or []:
                    rules_by_control[str(control_id)].add(rule_id)
        if framework == CE_FRAMEWORK_KEY:
            rules_by_control = _platform_rules(rules_by_control, platform, mappings is None)
            # Requirement rows come from the catalog, so requirements no rule maps to still appear.
            frameworks[framework] = build_cyber_essentials_section(
                framework_entry(framework),
                rules_by_control,
                evaluate=lambda rule_id: _rule_evaluation(
                    rule_id,
                    open_by_rule,  # noqa: B023 - the closure runs within this loop iteration, so late binding cannot leak
                    accepted_by_rule,  # noqa: B023 - the closure runs within this loop iteration, so late binding cannot leak
                    complete,
                    normalized_snapshot,
                    not_applicable,
                    licence_limited,
                    unevaluated,
                    registration_gaps=registration_gaps,
                ),
                open_by_rule=open_by_rule,
                control_status=_control_status,
                status_order=_STATUS_ORDER,
                confidence=_shipped_cyber_essentials_confidence() if mappings is None else None,
            )
            continue
        controls = []
        for control_id in sorted(rules_by_control):
            rule_ids = sorted(rules_by_control[control_id])
            evaluations = [
                _rule_evaluation(
                    rule_id,
                    open_by_rule,
                    accepted_by_rule,
                    complete,
                    normalized_snapshot,
                    not_applicable,
                    licence_limited,
                    unevaluated,
                    framework=framework,
                    registration_gaps=registration_gaps,
                )
                for rule_id in rule_ids
            ]
            for index, evaluation in enumerate(evaluations):
                gap = (
                    _basis_requirement_gap(evaluation["rule_id"], framework, control_id, normalized_snapshot, basis_requirements)
                    if evaluation["status"] == "pass"
                    else None
                )
                if gap:
                    evaluations[index] = {"rule_id": evaluation["rule_id"], "status": _NOT_ASSESSED, "evaluated": False, "reason": gap}
            not_covered = _rules_not_covered(evaluations, normalized_snapshot)
            statuses = [evaluation["status"] for evaluation in evaluations if evaluation["rule_id"] not in not_covered]
            finding_ids = sorted({fid for rule_id in rule_ids for fid in open_by_rule.get(rule_id, [])})
            controls.append(
                {
                    "control_id": control_id,
                    "title": framework_control_title(framework, control_id),
                    "status": _control_status(statuses),
                    "rule_ids": rule_ids,
                    # A list, not a mapping: rule ids such as
                    # ``app_credentials.*`` would trip the bundle's
                    # sensitive-key scan if used as object keys.
                    "rule_statuses": evaluations,
                    **({"rules_not_covered": not_covered} if not_covered else {}),
                    "open_finding_count": len(finding_ids),
                    "finding_ids": finding_ids[:20],
                }
            )
        entry = framework_entry(framework)
        status_counts = _count(control["status"] for control in controls)
        frameworks[framework] = {
            "title": entry.get("title"),
            "version": entry.get("version"),
            "published": entry.get("published"),
            "status_counts": {status: status_counts.get(status, 0) for status in _STATUS_ORDER},
            "controls": controls,
        }
    return {
        "schema_version": BASELINE_ALIGNMENT_SCHEMA_VERSION,
        "catalog_verified_on": load_framework_catalog().get("verified_on"),
        "assessed_collectors": sorted(item for item in complete if item),
        "frameworks": frameworks,
        "unmapped_findings": unmapped_findings(findings),
        "secure_score": build_secure_score_reconciliation(
            findings,
            normalized_snapshot,
            mappings=mapping_rows,
            control_statuses={row["control_id"]: row["status"] for row in frameworks["ms_secure_score"]["controls"]},
        ),
    }
