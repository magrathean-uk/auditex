"""CIS M365 v8.0.0 all-user authentication strength checks over collected Conditional Access evidence."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Mapping
from typing import Any

from .conditional_access_plans import (
    CLEAR_STATES,
    NOT_COLLECTED_LIMITATION,
    PLANS_NOT_COLLECTED,
    STATE_NOT_COLLECTED,
    PolicyPlans,
)
from .identity_controls import (
    _BUILT_IN_MFA_STRENGTH_IDS,
    _MULTI_FACTOR_MODES,
    _PHISHING_RESISTANT_MODES,
    _PHISHING_RESISTANT_STRENGTH_ID,
    _READ_CONDITION_FIELDS,
    _READ_LIST_CONDITIONS,
    _SINGLE_FACTOR_MODES,
    VERDICT_ENFORCED,
    VERDICT_NOT_ENFORCED,
    VERDICT_UNKNOWN,
    Evidence,
    _narrowing_reasons,
    _policy_summary,
    _populated,
    _scope_reasons,
    policy_targeting,
)

MFA_STRENGTH = "cis_v8_mfa_strength"
PHISHING_RESISTANT = "cis_v8_phishing_resistant_mfa"
FINDING_RULES = {
    MFA_STRENGTH: "ca.cis_v8_mfa_strength_not_enforced",
    PHISHING_RESISTANT: "ca.cis_v8_phishing_resistant_mfa_not_enforced",
}

# The two directory synchronization roles accepted by the published v8 audit.
_SYNC_ROLES = frozenset({"d29b2b05-8046-44ba-8758-1e26182fcf32", "a92aed5d-d78a-4d16-b381-09adb37eb3b0"})
_GRANT_LIST_FIELDS = ("builtInControls", "termsOfUse", "customAuthenticationFactors")
_GRANT_FIELDS = frozenset({*_GRANT_LIST_FIELDS, "operator", "authenticationStrength"})
_KNOWN_BUILT_IN_GRANTS = frozenset({
    "block", "mfa", "compliantdevice", "domainjoineddevice", "approvedapplication", "compliantapplication", "passwordchange",
    "riskremediation",
})
_SPECIAL_CONDITION_FIELDS = {
    "users": {"includeGuestsOrExternalUsers", "excludeGuestsOrExternalUsers"},
    "applications": {"applicationFilter"},
    "devices": {"deviceFilter"},
    "authenticationFlows": {"transferMethods"},
}
_KNOWN_METHODS = _MULTI_FACTOR_MODES | _SINGLE_FACTOR_MODES | {"microsoftauthenticatorpush"}
_SCOPE_UNREAD = "policy_scope_unread"
_STRENGTH_UNREAD = "authentication_strength_unverified"


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value == value.strip()


def _string_list(value: Any) -> bool:
    return value is None or isinstance(value, list) and all(_text(item) for item in value)


def _unknown_fields(row: Mapping[str, Any], fields: Collection[str]) -> bool:
    return any(key not in fields and not key.startswith("@odata.") and _populated(value) for key, value in row.items())


def _filter_readable(value: Any) -> bool:
    if value is None or value == {}:
        return True
    return (
        isinstance(value, Mapping)
        and not _unknown_fields(value, {"mode", "rule"})
        and (
            (value.get("mode") is None and value.get("rule") is None)
            or (value.get("mode") in ("include", "exclude") and _text(value.get("rule")))
        )
    )


def _guest_scope_readable(value: Any) -> bool:
    if value is None or value == {}:
        return True
    if not isinstance(value, Mapping) or _unknown_fields(value, {"guestOrExternalUserTypes", "externalTenants"}):
        return False
    types = value.get("guestOrExternalUserTypes")
    if not _text(types) or "unknownfuturevalue" in types.lower():
        return False
    tenants = value.get("externalTenants")
    return tenants is None or (
        isinstance(tenants, Mapping)
        and not _unknown_fields(tenants, {"membershipKind", "members"})
        and tenants.get("membershipKind") in ("all", "enumerated")
        and _string_list(tenants.get("members"))
        and (tenants["membershipKind"] != "enumerated" or bool(tenants.get("members")))
    )


def _scope_readable(conditions: Any) -> bool:
    """Distinguish a malformed value from an unset condition before reading scope."""
    if not isinstance(conditions, Mapping) or not all(isinstance(conditions.get(key), Mapping) for key in ("users", "applications")):
        return False
    # Insider risk and transfer methods are enums rather than arrays in Microsoft Graph.
    list_conditions = _READ_LIST_CONDITIONS - {"insiderRiskLevels"}
    if not all(_string_list(conditions.get(key)) for key in list_conditions):
        return False
    insider = conditions.get("insiderRiskLevels")
    if insider is not None and not _text(insider):
        return False
    for key, fields in _READ_CONDITION_FIELDS.items():
        item = conditions.get(key)
        if item is None:
            continue
        if not isinstance(item, Mapping) or not all(
            _string_list(item.get(field)) for field in fields - _SPECIAL_CONDITION_FIELDS.get(key, set())
        ):
            return False
    users = conditions["users"]
    devices = conditions.get("devices") or {}
    flows = conditions.get("authenticationFlows") or {}
    transfer = flows.get("transferMethods")
    return (
        all(_guest_scope_readable(users.get(field)) for field in _SPECIAL_CONDITION_FIELDS["users"])
        and _filter_readable(conditions["applications"].get("applicationFilter"))
        and _filter_readable(devices.get("deviceFilter"))
        and (transfer is None or _text(transfer))
    )


def _scope_restrictions(targeting: dict[str, Any], conditions: Mapping[str, Any]) -> list[str]:
    """Known ways an otherwise relevant policy does not reach every user and resource."""
    # The generic helper accepts a subset of client types with equivalent modern coverage. CIS asks for the All choice.
    reasons = _scope_reasons(targeting, client_types_cover="all" in {item.lower() for item in targeting["client_app_types"]})
    reasons.extend(reason for reason in _narrowing_reasons(targeting) if reason != "conditions_unread")
    if set(map(str.lower, targeting["exclude_roles"])) - _SYNC_ROLES:
        reasons.append("excludes_roles")
    # Some Graph API versions return the unset enum as "none".
    transfer = (conditions.get("authenticationFlows") or {}).get("transferMethods")
    if transfer and transfer.lower() == "none":
        reasons.remove("narrowed_by_authentication_flow")
    return reasons


def _grant_reason(policy: Mapping[str, Any]) -> tuple[str | None, bool]:
    """Return a reason and whether an unread setting could change it."""
    grant = policy.get("grantControls")
    if grant is None:
        return "authentication_strength_not_required", False
    if not isinstance(grant, Mapping):
        return "policy_grant_unread", True
    strength = grant.get("authenticationStrength")
    if strength is None:
        return "authentication_strength_not_required", False
    if not isinstance(strength, Mapping) or not _text(strength.get("id")):
        return _STRENGTH_UNREAD, True
    if _unknown_fields(grant, _GRANT_FIELDS) or not all(_string_list(grant.get(key)) for key in _GRANT_LIST_FIELDS):
        return "policy_grant_unread", True
    controls = {item.lower() for item in grant.get("builtInControls") or []}
    if "block" in controls:
        return "block_grant", False
    # Graph forbids combining the ordinary MFA grant with an authentication strength, even with AND.
    if "mfa" in controls or controls - _KNOWN_BUILT_IN_GRANTS:
        return "policy_grant_unread", True
    if controls & {"passwordchange", "riskremediation"}:
        return "grant_requires_risk_condition", False
    operator = grant.get("operator")
    if operator is not None and not _text(operator):
        return "policy_grant_unread", True
    operator = operator.upper() if operator else None
    if operator not in (None, "AND", "OR"):
        return "policy_grant_unread", True
    if any(grant.get(key) for key in _GRANT_LIST_FIELDS) and operator != "AND":
        return ("grant_operator_or_with_other_controls", False) if operator == "OR" else ("policy_grant_unread", True)
    return None, False


def _strength_reason(
    strength: Mapping[str, Any], definitions: list[Mapping[str, Any]], *, phishing_resistant: bool, complete: bool,
) -> tuple[str | None, bool]:
    """Resolve one exact strength reference. A Boolean result needs consistent data for that ID."""
    identifier = strength["id"].lower()
    built_in = identifier in _BUILT_IN_MFA_STRENGTH_IDS
    if not phishing_resistant and not built_in:
        return "not_a_built_in_mfa_strength", False

    expected_type = "builtin" if built_in else "custom"
    methods: set[frozenset[str]] = set()
    embedded = strength.get("allowedCombinations")
    for row in (strength, *definitions):
        kind = row.get("policyType")
        requirements = row.get("requirementsSatisfied")
        allowed = row.get("allowedCombinations")
        if kind is not None and (not _text(kind) or kind.lower() != expected_type):
            return _STRENGTH_UNREAD, True
        if requirements is not None and (not _text(requirements) or requirements.lower() != "mfa"):
            return _STRENGTH_UNREAD, True
        if not phishing_resistant or allowed is None:
            continue
        if not allowed or not _string_list(allowed):
            return _STRENGTH_UNREAD, True
        methods.add(frozenset(item.lower() for item in allowed))
    if not phishing_resistant:
        return None, False
    if len(methods) > 1:
        return _STRENGTH_UNREAD, True
    if not methods:
        if built_in:
            return (None, False) if identifier == _PHISHING_RESISTANT_STRENGTH_ID else ("strength_allows_other_methods", False)
        return _STRENGTH_UNREAD, True
    if not built_in and not complete and embedded is None:
        return _STRENGTH_UNREAD, True
    allowed_methods = next(iter(methods))
    supported = allowed_methods <= _PHISHING_RESISTANT_MODES
    if built_in and supported != (identifier == _PHISHING_RESISTANT_STRENGTH_ID):
        return _STRENGTH_UNREAD, True
    if supported:
        return None, False
    if any(
        modes <= _KNOWN_METHODS and modes - _PHISHING_RESISTANT_MODES
        for modes in (set(map(str.strip, item.split(","))) for item in allowed_methods)
    ):
        return "strength_allows_other_methods", False
    return _STRENGTH_UNREAD, True


def _policy_result(
    policy: Mapping[str, Any], definitions: Mapping[str, list[Mapping[str, Any]]], *, phishing_resistant: bool,
    strengths_complete: bool, sanctioned: Collection[str],
) -> tuple[list[str], bool, dict[str, Any] | None]:
    """Reasons, whether they describe uncertainty, and targeting for evidence display."""
    state = policy.get("state")
    if state in ("disabled", "enabledForReportingButNotEnforced"):
        return ["policy_not_enabled"], False, None
    if state != "enabled":
        return ["policy_state_unread"], True, None
    grant_reason, grant_unknown = _grant_reason(policy)
    if grant_reason and not grant_unknown:
        return [grant_reason], False, None
    conditions = policy.get("conditions")
    if not _scope_readable(conditions):
        return [_SCOPE_UNREAD], True, None
    targeting = policy_targeting(policy)
    restrictions = _scope_restrictions(targeting, conditions)
    if restrictions:
        return restrictions, False, targeting
    if grant_unknown:
        return [grant_reason], True, targeting
    strength = policy["grantControls"]["authenticationStrength"]
    reason, unknown = _strength_reason(
        strength, definitions.get(strength["id"].lower(), []), phishing_resistant=phishing_resistant, complete=strengths_complete
    )
    if reason and not unknown:
        return [reason], False, targeting

    undecided = [reason] if reason else []
    if targeting["unread_conditions"] or any(
        "unknownfuturevalue" in {item.lower() for item in targeting[key]}
        for key in ("client_app_types", "include_platforms", "include_locations")
    ):
        undecided.append(_SCOPE_UNREAD)
    if targeting["exclude_guests_or_external_users"] or targeting["exclude_groups"]:
        undecided.append("principal_exclusion_review_unverified")
    if targeting["exclude_users"]:
        listed = {item.lower() for item in targeting["exclude_users"]}
        undecided.append(
            "emergency_access_exclusion_review_unverified" if listed <= sanctioned else "principal_exclusion_review_unverified"
        )
    return undecided, bool(undecided), targeting


def evaluate_cis_authentication_strength(
    *,
    policies: Evidence,
    authentication_strengths: Evidence,
    lookups: Mapping[str, Mapping[str, str]],
    sanctioned: Collection[str] = frozenset(),
    policy_plans: PolicyPlans = PLANS_NOT_COLLECTED,
) -> list[dict[str, Any]]:
    """Read two v8 controls independently. One policy must prove the whole requirement."""
    definitions: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in authentication_strengths.rows:
        if _text(row.get("id")):
            definitions[row["id"].lower()].append(row)
    results: list[dict[str, Any]] = []
    policy_ids = [row["id"].lower() for row in policies.rows if _text(row.get("id"))]
    policies_conflict = len(policy_ids) != len(set(policy_ids))
    for control, title in (
        (MFA_STRENGTH, "CIS v8 MFA strength for all users"),
        (PHISHING_RESISTANT, "CIS v8 phishing-resistant MFA strength for all users"),
    ):
        qualifying = []
        near_miss = []
        unverified = []
        reasons = set()
        record: dict[str, Any] = {
            "control": control,
            "title": title,
            "basis": [],
            "policy_collection": policies.summary(),
            "authentication_strength_collection": authentication_strengths.summary(),
            "policy_plans": policy_plans.view(),
            "qualifying_policies": qualifying,
            "non_qualifying_mfa_policies": near_miss,
            "unverified_policies": unverified,
        }
        if policies.usable and not policies_conflict and len(policy_ids) == len(policies.rows):
            for policy in policies.rows:
                doubts, unknown, targeting = _policy_result(
                    policy, definitions, phishing_resistant=control == PHISHING_RESISTANT,
                    strengths_complete=authentication_strengths.usable, sanctioned=sanctioned,
                )
                if unknown:
                    reasons.update(doubts)
                if targeting is not None:
                    summary = _policy_summary(policy, targeting, lookups, doubts, sanctioned)
                    (unverified if unknown else near_miss if doubts else qualifying).append(summary)
        else:
            reasons.add("policy_collection_unverified" if policies.usable else f"policy_collection_{policies.state}")
        if qualifying:
            record.update(
                verdict=VERDICT_ENFORCED, basis=["conditional_access_policy"], reasons=[],
                basis_summary="One enabled policy covers all users and resources with the required authentication strength.",
            )
        elif reasons:
            record.update(
                verdict=VERDICT_UNKNOWN, reasons=sorted(reasons),
                basis_summary="The collected evidence does not establish whether one policy meets the required scope and strength.",
            )
        elif policy_plans.state in CLEAR_STATES:
            record.update(
                verdict=VERDICT_NOT_ENFORCED, reasons=[],
                basis_summary="No enabled policy covers all users and resources with the required authentication strength.",
            )
        else:
            summary = NOT_COLLECTED_LIMITATION if policy_plans.state == STATE_NOT_COLLECTED else policy_plans.sentence
            record.update(verdict=VERDICT_UNKNOWN, reasons=[policy_plans.reason], basis_summary=summary)
            if policy_plans.state != STATE_NOT_COLLECTED:
                record["policies_only_verdict"] = VERDICT_NOT_ENFORCED
        results.append(record)
    return results
