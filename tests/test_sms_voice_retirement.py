"""Microsoft retires its own SMS and voice delivery for MFA: the policies and the accounts that depend on it."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import sms_voice_retirement
from azure_tenant_audit.autopilot import is_evidence_gap
from azure_tenant_audit.baselines import rule_evidence_collectors, rule_inputs_gap
from azure_tenant_audit.findings import _FALLBACK_FINDING_TEMPLATES, build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = json.loads((REPO_ROOT / "configs" / "finding-templates.json").read_text(encoding="utf-8"))
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
MEMBER_DATE, LATER_DATE = "2027-02-01", "2027-07-01"
PHONE_ONLY = ["password,sms", "password,voice", "sms,federatedSingleFactor"]
MIXED = ["password,sms", "fido2"]
POLICY_RULE, POLICY_GAP = "ca.strength_sms_voice_only", "ca.strength_sms_voice_only_unverified"
ACCOUNT_RULE, ACCOUNT_GAP = "identity.mfa_phone_only", "identity.mfa_phone_only_unverified"
REFUSED = {"error": "Forbidden", "error_class": "insufficient_permissions"}


def _strength(strength_id: str = "strength-1", combinations: Any = None, **extra: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"id": strength_id, "displayName": "Phone sign-in", **extra}
    if combinations is not None:
        row["allowedCombinations"] = combinations
    return row


def _policy(strength: Any, *, state: str = "enabled", operator: str | None = "OR", **grant: Any) -> dict[str, Any]:
    return {
        "id": "ca-1",
        "displayName": "MFA for staff",
        "state": state,
        "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}},
        "grantControls": {"operator": operator, "builtInControls": [], "authenticationStrength": strength, **grant},
    }


def _access(*policies: dict[str, Any], strengths: Any = ()) -> dict[str, Any]:
    return _snapshot({"conditional_access": {
        "conditionalAccessPolicies": {"value": list(policies)},
        "authenticationStrengthPolicies": strengths if isinstance(strengths, dict) else {"value": list(strengths)},
        "identitySecurityDefaultsEnforcementPolicy": {"id": "sd", "isEnabled": False},
    }})


def _snapshot(payloads: dict[str, Any]) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)


def _row(user_id: str, methods: Any = None, *, user_type: str | None = "member", registered: Any = True, **extra: Any) -> dict[str, Any]:
    row = {"id": user_id, "userPrincipalName": f"{user_id}@example.test", "isMfaRegistered": registered,
           "isMfaCapable": registered, **extra}
    if user_type:
        row["userType"] = user_type
    if methods is not None:
        row["methodsRegistered"] = methods
    return row


def _accounts(*rows: dict[str, Any], assignments: Any = (), disabled: tuple[str, ...] = (), **governance: Any) -> dict[str, Any]:
    payloads: dict[str, Any] = {
        "identity": {
            "users": {"value": [
                {"id": row["id"], "userPrincipalName": row["userPrincipalName"], "accountEnabled": row["id"] not in disabled,
                 "userType": str(row.get("userType") or "member").capitalize()}
                for row in {item["id"]: item for item in rows}.values()
            ]},
            "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
            "roleAssignments": assignments if isinstance(assignments, dict) else {"value": list(assignments)},
        },
        "auth_methods": {"userRegistrationDetails": {"value": list(rows)}},
        "identity_governance": {"roleEligibilitySchedules": {"value": []}, "roleAssignmentSchedules": {"value": []}, **governance},
    }
    return _snapshot(payloads)


def _assign(principal_id: str) -> dict[str, Any]:
    return {"id": f"a-{principal_id}", "roleDefinitionId": GLOBAL_ADMIN, "principalId": principal_id, "directoryScopeId": "/"}


def _by_rule(snapshot: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [row for row in build_findings([], normalized_snapshot=snapshot) if row["rule_id"] == rule_id]


def _assert_refs_resolve(snapshot: dict[str, Any], finding: dict[str, Any]) -> None:
    assert finding["evidence_refs"] and not finding.get("evidence_ref_generated")
    for ref in finding["evidence_refs"]:
        keys = {row.get("key") for row in snapshot[Path(ref["artifact_path"]).stem]["records"]}
        assert ref["record_key"] in keys, ref


# --- Conditional Access policies ---------------------------------------------------------------


@pytest.mark.parametrize("in_policy", [True, False], ids=["combinations in the policy", "combinations in the strength list"])
def test_a_policy_only_sms_or_voice_can_satisfy_is_reported(in_policy: bool) -> None:
    listed = _strength(combinations=PHONE_ONLY)
    snapshot = _access(_policy(_strength(combinations=PHONE_ONLY if in_policy else None)), strengths=() if in_policy else (listed,))

    [finding] = _by_rule(snapshot, POLICY_RULE)

    assert finding["severity"] == "low"
    assert finding["affected_objects"] == ["MFA for staff"]
    assert finding["returned_value"]["authentication_strength"] == {"id": "strength-1", "display_name": "Phone sign-in"}
    assert finding["returned_value"]["allowed_combinations"] == PHONE_ONLY
    assert "MFA for staff" in finding["description"] and "Phone sign-in" in finding["description"]
    _assert_refs_resolve(snapshot, finding)
    assert not _by_rule(snapshot, POLICY_GAP)
    # The verdict on whether MFA is required is right, and it does not change.
    assert {row["control"]: row["verdict"] for row in snapshot["identity_control_verdicts"]["records"]}["effective_mfa"] == "enforced"


def test_a_strength_with_another_way_in_is_not_reported() -> None:
    snapshot = _access(_policy(_strength(combinations=MIXED)))

    assert not _by_rule(snapshot, POLICY_RULE) and not _by_rule(snapshot, POLICY_GAP)
    assert rule_inputs_gap(POLICY_RULE, snapshot) is None


@pytest.mark.parametrize("other", [
    {"builtInControls": ["compliantDevice"]}, {"termsOfUse": ["terms-1"]}, {"customAuthenticationFactors": ["factor-1"]},
])
@pytest.mark.parametrize("operator, reported", [("OR", False), ("AND", True)])
def test_with_another_control_only_the_operator_and_makes_the_strength_required(
    operator: str, reported: bool, other: dict[str, Any]
) -> None:
    snapshot = _access(_policy(_strength(combinations=PHONE_ONLY), operator=operator, **other))

    assert bool(_by_rule(snapshot, POLICY_RULE)) is reported
    assert not _by_rule(snapshot, POLICY_GAP)


def test_with_another_control_and_no_readable_operator_the_answer_is_not_determined() -> None:
    snapshot = _access(_policy(_strength(combinations=PHONE_ONLY), operator=None, builtInControls=["compliantDevice"]))

    assert not _by_rule(snapshot, POLICY_RULE)
    [finding] = _by_rule(snapshot, POLICY_GAP)
    assert finding["evidence"]["policies"][0]["reason"] == "grant_operator_not_read"


@pytest.mark.parametrize("state", ["disabled", "enabledForReportingButNotEnforced"])
@pytest.mark.parametrize("combinations", [PHONE_ONLY, None])
def test_a_policy_that_is_not_enforced_blocks_nobody(state: str, combinations: Any) -> None:
    snapshot = _access(_policy(_strength(combinations=combinations), state=state))

    assert not _by_rule(snapshot, POLICY_RULE) and not _by_rule(snapshot, POLICY_GAP)


def test_a_policy_without_an_authentication_strength_and_a_block_are_left_alone() -> None:
    snapshot = _access(
        _policy(None, builtInControls=["mfa"]),
        {**_policy({"id": None, "displayName": None}, builtInControls=["mfa"]), "id": "ca-2"},
        {**_policy(None, builtInControls=["block"]), "id": "ca-3"},
        {**_policy(None), "id": "ca-4", "grantControls": None},
    )

    assert not _by_rule(snapshot, POLICY_RULE) and not _by_rule(snapshot, POLICY_GAP)
    assert not [row for row in snapshot["conditional_access_graph"]["records"] if "sms_voice_requirement" in row]


@pytest.mark.parametrize("strengths, own, reason", [
    ((), None, "authentication_strength_not_found"),
    (REFUSED, None, "authentication_strength_not_found"),
    ((_strength("another", MIXED),), None, "authentication_strength_not_found"),
    ((_strength(),), None, "allowed_combinations_not_returned"),
    ((_strength(combinations=[]),), None, "allowed_combinations_not_returned"),
    # Split at the comma this text would read as a password on its own, which is neither SMS nor voice.
    ((), "password,sms", "authentication_strength_not_found"),
    ((_strength(combinations="password,sms"),), None, "allowed_combinations_not_returned"),
    ((_strength(combinations=["password,sms", 7]),), None, "allowed_combinations_not_returned"),
    ((_strength(combinations=PHONE_ONLY), _strength(combinations=MIXED)), None, "authentication_strength_conflict"),
    ((_strength(combinations=["password,sms", "unknownFutureValue"]),), None, "authentication_method_not_recognised"),
    ((_strength(combinations=["password,sms", ","]),), None, "authentication_method_not_recognised"),
])
def test_a_strength_that_cannot_be_resolved_is_not_determined(strengths: Any, own: Any, reason: str) -> None:
    snapshot = _access(_policy(_strength(combinations=own)), strengths=strengths)

    assert not _by_rule(snapshot, POLICY_RULE)
    [finding] = _by_rule(snapshot, POLICY_GAP)
    assert finding["severity"] == "low"
    assert finding["affected_objects"] == ["MFA for staff"]
    assert finding["returned_value"] == {"policy_count": 1, "reasons": [reason]}
    assert is_evidence_gap(finding)
    _assert_refs_resolve(snapshot, finding)
    assert rule_inputs_gap(POLICY_RULE, snapshot) == "sms_voice_requirement_not_determined:1"
    assert rule_inputs_gap(POLICY_GAP, snapshot) is None


@pytest.mark.parametrize("strength", ["strength-1", {"displayName": "No id"}])
def test_a_malformed_strength_is_not_determined(strength: Any) -> None:
    [finding] = _by_rule(_access(_policy(strength)), POLICY_GAP)

    assert finding["returned_value"]["reasons"] == ["authentication_strength_not_readable"]


def test_a_built_in_strength_is_known_to_accept_other_methods() -> None:
    snapshot = _access(_policy({"id": "00000000-0000-0000-0000-000000000002", "displayName": "Multifactor authentication"}))

    assert not _by_rule(snapshot, POLICY_RULE) and not _by_rule(snapshot, POLICY_GAP)


def test_a_policy_list_that_was_cut_does_not_show_that_no_policy_is_affected() -> None:
    snapshot = _snapshot({"conditional_access": {"conditionalAccessPolicies": {
        "value": [_policy(_strength(combinations=MIXED))], "collection_truncated": True, "truncation_reason": "operator_limit", "result_limit": 1,
    }}})

    assert rule_inputs_gap(POLICY_RULE, snapshot) == "conditional_access_policies_not_read_in_full"
    assert rule_inputs_gap(POLICY_RULE, None) == "inputs_not_available"


# --- accounts ----------------------------------------------------------------------------------


def test_accounts_with_only_phone_methods_are_one_finding_with_the_date_of_each_group() -> None:
    snapshot = _accounts(
        _row("member", ["mobilePhone", "email"]),
        _row("guest", ["mobilePhone"], user_type="guest"),
        _row("admin", ["officePhone", "alternateMobilePhone", "securityQuestion"], isAdmin=True),
        _row("eligible", ["mobilePhone"], isAdmin=True),
        _row("untyped", ["mobilePhone"], user_type=None),
        _row("authenticator", ["mobilePhone", "microsoftAuthenticatorPush"]),
        _row("off", ["mobilePhone"]),
        assignments=[_assign("admin")],
        disabled=("off",),
        roleEligibilitySchedules={"value": [{"id": "e-1", "principalId": "eligible", "roleDefinitionId": GLOBAL_ADMIN}]},
    )

    [finding] = _by_rule(snapshot, ACCOUNT_RULE)

    assert finding["severity"] == "low"
    dates = {row["account"].partition("@")[0]: row["retirement_dates"] for row in finding["evidence"]["accounts"]}
    assert dates == {
        "member": [MEMBER_DATE],
        "admin": [LATER_DATE],
        # The report does not separate an internal guest from an external one, and the February date is for internal guests.
        "guest": [MEMBER_DATE, LATER_DATE],
        # Microsoft names Global Administrators; it does not say whether that covers an account that is only eligible.
        "eligible": [MEMBER_DATE, LATER_DATE],
        "untyped": [MEMBER_DATE],
    }
    assert finding["returned_value"] == {
        "account_count": 5,
        "accounts_by_retirement_date": [
            {"retirement_dates": [MEMBER_DATE], "account_count": 2},
            {"retirement_dates": [MEMBER_DATE, LATER_DATE], "account_count": 2},
            {"retirement_dates": [LATER_DATE], "account_count": 1},
        ],
        "not_determined_count": 0,
    }
    _assert_refs_resolve(snapshot, finding)
    # Who holds Global Administrator comes from the administrator set, so the finding cites it.
    assert "effective_admin_set_summary:summary" in {ref["record_key"] for ref in finding["evidence_refs"]}
    assert not _by_rule(snapshot, ACCOUNT_GAP)


def test_without_the_administrator_set_a_member_may_have_either_date() -> None:
    snapshot = _accounts(_row("member", ["mobilePhone"]), assignments=REFUSED)

    [finding] = _by_rule(snapshot, ACCOUNT_RULE)

    assert finding["evidence"]["accounts"][0]["retirement_dates"] == [MEMBER_DATE, LATER_DATE]


def test_an_external_member_may_have_either_date() -> None:
    row = {**_row("partner", ["mobilePhone"]), "userPrincipalName": "partner_example.com#EXT#@acme.example.test"}

    [finding] = _by_rule(_accounts(row), ACCOUNT_RULE)

    assert finding["evidence"]["accounts"][0]["retirement_dates"] == [MEMBER_DATE, LATER_DATE]


def test_an_account_without_a_user_type_may_have_either_date() -> None:
    snapshot = _accounts(_row("u", ["mobilePhone"], user_type=None))
    for user in snapshot["users"]["records"]:
        user.pop("user_type")

    [finding] = _by_rule(snapshot, ACCOUNT_RULE)

    assert finding["evidence"]["accounts"][0]["user_type"] == "unknown"
    assert finding["evidence"]["accounts"][0]["retirement_dates"] == [MEMBER_DATE, LATER_DATE]


def test_phone_only_accounts_do_not_change_the_mfa_registration_results() -> None:
    snapshot = _accounts(_row("member", ["mobilePhone"]), _row("admin", ["mobilePhone"], isAdmin=True), assignments=[_assign("admin")])

    findings = build_findings([], normalized_snapshot=snapshot)

    assert not [row for row in findings if "mfa_not_registered" in row["rule_id"] or row["rule_id"].startswith("attack_path.")]
    [finding] = [row for row in findings if row["rule_id"] == ACCOUNT_RULE]
    assert not {"cis_m365_v7", "cisa_scuba", "ms_secure_score", "ms_zero_trust", "mcsb", "cyber_essentials"} & set(
        finding["framework_mappings"])


@pytest.mark.parametrize("row, reason", [
    (_row("u"), "method_names_not_returned"),
    (_row("u", "mobilePhone"), "method_names_not_returned"),
    (_row("u", ["mobilePhone", None]), "method_names_not_returned"),
    (_row("u", ["mobilePhone", "carrierPigeon"]), "method_not_classified"),
    (_row("u", ["carrierPigeon"]), "method_not_classified"),
    # A pass that runs out is neither a phone method nor a method that lasts.
    (_row("u", ["mobilePhone", "temporaryAccessPass"]), "method_not_classified"),
    (_row("u", []), "no_mfa_method_listed"),
    (_row("u", ["email"]), "no_mfa_method_listed"),
    (_row("u", ["mobilePhone"], registered=None), "mfa_registration_not_returned"),
    (_row("u", ["mobilePhone"], registered="true"), "mfa_registration_not_returned"),
])
def test_an_account_the_report_does_not_settle_is_not_determined(row: dict[str, Any], reason: str) -> None:
    snapshot = _accounts(row)

    assert not _by_rule(snapshot, ACCOUNT_RULE)
    [finding] = _by_rule(snapshot, ACCOUNT_GAP)
    assert finding["severity"] == "low"
    assert finding["returned_value"]["account_count"] == 1
    assert finding["returned_value"]["reasons"] == [reason]
    assert finding["returned_value"]["unclassified_methods"] == [
        name for name in row.get("methodsRegistered") or [] if name in {"carrierPigeon", "temporaryAccessPass"}]
    assert is_evidence_gap(finding)
    _assert_refs_resolve(snapshot, finding)
    assert rule_inputs_gap(ACCOUNT_RULE, snapshot) is not None


@pytest.mark.parametrize("row", [
    _row("u", ["microsoftAuthenticatorPush", "carrierPigeon"]),
    _row("u", ["PassKeyDeviceBound", "mobilePhone"]),
    _row("u", ["softwareOneTimePasscode"]),
    # The registration rules report an account without any method.
    _row("u", ["email"], registered=False),
    _row("u", registered=False),
])
def test_an_account_with_another_method_or_none_is_not_reported(row: dict[str, Any]) -> None:
    snapshot = _accounts(row)

    assert not _by_rule(snapshot, ACCOUNT_RULE) and not _by_rule(snapshot, ACCOUNT_GAP)
    assert rule_inputs_gap(ACCOUNT_RULE, snapshot) is None


def test_rows_of_one_account_that_disagree_are_not_determined() -> None:
    snapshot = _accounts(_row("u", ["mobilePhone"]), _row("u", ["fido2"]))

    assert not _by_rule(snapshot, ACCOUNT_RULE)
    [finding] = _by_rule(snapshot, ACCOUNT_GAP)
    assert finding["returned_value"]["reasons"] == ["conflicting_rows"]


def test_the_account_lists_are_bounded_and_the_counts_are_not() -> None:
    rows = [_row(f"u{index:03d}", ["mobilePhone"]) for index in range(40)]
    unknown = [_row(f"x{index:03d}", [f"method{index}"]) for index in range(40)]

    findings = {rule: _by_rule(_accounts(*reversed(rows), *unknown), rule)[0] for rule in (ACCOUNT_RULE, ACCOUNT_GAP)}

    for finding in findings.values():
        assert finding["returned_value"]["account_count"] == 40
        assert len(finding["affected_objects"]) == len(finding["evidence"]["accounts"]) == 25
        assert finding["evidence"]["accounts_not_listed"] == 15
    assert findings[ACCOUNT_RULE]["affected_objects"][0] == "u000@example.test"
    assert findings[ACCOUNT_RULE]["returned_value"]["not_determined_count"] == 40
    assert len(findings[ACCOUNT_GAP]["returned_value"]["unclassified_methods"]) == 10


def test_the_registration_record_keeps_the_method_types_and_nothing_else() -> None:
    row = _row("u", ["mobilePhone"], defaultMfaMethod="mobilePhone", phoneNumber="+44 7700 900000")

    [record] = _accounts(row)["auth_method_registration_objects"]["records"]

    assert record["methods_registered"] == ["mobilePhone"] and record["mfa_phone_only"] == "yes"
    assert "7700" not in json.dumps(record) and "defaultMfaMethod" not in json.dumps(record)


@pytest.mark.parametrize(("registered", "methods", "state", "reason"), [
    (True, None, "not_determined", "method_names_not_returned"),
    (True, [], "not_determined", "no_mfa_method_listed"),
    (True, ["EMAIL", "mObIlEpHoNe"], "yes", None),
    (True, ["OneUnknown", "MobilePhone", "anotherUnknown"], "not_determined", "method_not_classified"),
    (False, ["MobilePhone"], "not_determined", "registration_contradicts_itself"),
    (False, ["mobilePhone", "FIDo2"], "no", None),
])
def test_registration_methods_keep_their_classification_and_original_order(registered, methods, state, reason):
    fields = sms_voice_retirement.registration_fields({"isMfaRegistered": registered, "methodsRegistered": methods})
    assert fields == {"methods_registered": methods, "mfa_phone_only": state, "mfa_phone_only_reason": reason}


def test_unclassified_methods_keep_original_spelling_duplicates_and_order():
    assert sms_voice_retirement.unclassified_methods(["OneUnknown", "MobilePhone", "anotherUnknown", "OneUnknown"]) == [
        "OneUnknown", "anotherUnknown", "OneUnknown",
    ]


def test_a_missing_registration_row_keeps_the_account_question_open() -> None:
    snapshot = _accounts(_row("u", ["fido2"]))
    snapshot["auth_method_registration_objects"]["records"] = []

    assert rule_inputs_gap(ACCOUNT_RULE, snapshot) == "registration_report_incomplete:1"
    assert rule_evidence_collectors(ACCOUNT_RULE) == ("auth_methods",)


# --- texts -------------------------------------------------------------------------------------


@pytest.mark.parametrize("rule_id", [POLICY_RULE, POLICY_GAP, ACCOUNT_RULE, ACCOUNT_GAP])
def test_every_text_keeps_the_provider_exception_and_both_dates(rule_id: str) -> None:
    template = TEMPLATES[rule_id]

    description = template["description"]
    assert template["risk_rating"] == "low"
    assert "Microsoft-provided" in description
    assert "Auditex does not read whether a telephony provider is configured" in description
    assert "1 February 2027" in description and "1 July 2027 for Global Administrators and external users" in description


def test_the_advice_to_register_a_method_rules_out_sms_and_voice() -> None:
    practice = (REPO_ROOT / "configs" / "ce-plus-practice.json").read_text(encoding="utf-8")
    proof = next(row["proof_to_gather"] for row in json.loads(practice)["actions"] if row["id"] == "ce.act.uac.resolve_mfa_registration_m365")

    # The user rule covers members who are no administrators, so it gives their date only.
    for text in (TEMPLATES["identity.user_mfa_not_registered"]["remediation"],
                 _FALLBACK_FINDING_TEMPLATES["identity.user_mfa_not_registered"]["remediation"]):
        assert text.startswith(
            "Have the user register an MFA method other than SMS or voice, preferably a passkey. "
            "Microsoft-provided SMS and voice authentication retires from 1 February 2027.")
        assert "July" not in text
    assert proof == (
        "Have each user and administrator the audit lists register an MFA method other than SMS or voice, preferably a passkey, then "
        "re-run the audit to show the registration. Microsoft-provided SMS and voice authentication retires from 1 February 2027 "
        "(1 July 2027 for Global Administrators and external users).")


def _without_row(*rows: dict[str, Any], missing: dict[str, Any], disabled: tuple[str, ...] = ()) -> dict[str, Any]:
    """A tenant in which the registration report has no row for one user."""
    full = _accounts(*rows, missing, disabled=disabled)
    section = full["auth_method_registration_objects"]
    section["records"] = [row for row in section["records"] if row["id"] != missing["id"]]
    return full


@pytest.mark.parametrize("user_type", ["member", "guest"])
def test_an_account_without_a_row_in_the_report_is_not_silent(user_type: str) -> None:
    snapshot = _without_row(_row("phone", ["mobilePhone"]), missing=_row("absent", ["mobilePhone"], user_type=user_type))
    (main,) = _by_rule(snapshot, ACCOUNT_RULE)
    assert (main["returned_value"]["account_count"], main["returned_value"]["not_determined_count"]) == (1, 1)
    (gap,) = _by_rule(snapshot, ACCOUNT_GAP)
    assert gap["affected_objects"] == ["absent@example.test"] and gap["returned_value"]["reasons"] == ["no_registration_row"]
    _assert_refs_resolve(snapshot, gap)
    # A later run that lost the row does not show that the account has another method.
    assert rule_inputs_gap(ACCOUNT_RULE, snapshot) == "registration_report_incomplete:1"


def test_a_disabled_account_leaves_nothing_open() -> None:
    rows = _row("good", ["fido2"]), _row("off", ["mobilePhone", "temporaryAccessPass"])
    assert rule_inputs_gap(ACCOUNT_RULE, _accounts(*rows, disabled=("off",))) is None
    assert rule_inputs_gap(ACCOUNT_RULE, _accounts(*rows)) == "mfa_phone_only_not_determined:1"
    lost = _without_row(rows[0], missing=rows[1], disabled=("off",))
    assert rule_inputs_gap(ACCOUNT_RULE, lost) is None and not _by_rule(lost, ACCOUNT_GAP)


def test_a_row_that_contradicts_itself_is_not_determined() -> None:
    snapshot = _accounts(_row("guest", ["mobilePhone"], user_type="guest", registered=False), _row("none", ["email"], registered=False))
    (gap,) = _by_rule(snapshot, ACCOUNT_GAP)
    assert gap["affected_objects"] == ["guest@example.test"]
    assert gap["returned_value"]["reasons"] == ["registration_contradicts_itself"]


@pytest.mark.parametrize("state", [None, "", "unknownFutureValue"])
def test_a_policy_whose_state_was_not_read_is_not_determined(state: Any) -> None:
    snapshot = _access(_policy(_strength(combinations=PHONE_ONLY), state=state))
    assert not _by_rule(snapshot, POLICY_RULE)
    (gap,) = _by_rule(snapshot, POLICY_GAP)
    assert gap["returned_value"]["reasons"] == ["policy_state_not_read"]
    assert rule_inputs_gap(POLICY_RULE, snapshot) == "sms_voice_requirement_not_determined:1"
    # The state does not matter when the strength accepts another method.
    assert not _by_rule(_access(_policy(_strength(combinations=MIXED), state=state)), POLICY_GAP)


def test_the_list_of_undecided_policies_says_what_it_leaves_out() -> None:
    policies = [{**_policy(_strength(f"s-{index}")), "id": f"ca-{index}"} for index in range(31)]
    (gap,) = _by_rule(_access(*policies, strengths=REFUSED), POLICY_GAP)
    assert (gap["returned_value"]["policy_count"], len(gap["evidence"]["policies"]), gap["evidence"]["policies_not_listed"]) == (31, 25, 6)


def test_the_text_that_reports_print_has_the_dates_the_provider_and_the_count() -> None:
    """The Markdown and HTML reports print the impact and the remediation, not the description."""
    (accounts,) = _by_rule(_accounts(*(_row(f"u{index:02}", ["mobilePhone"]) for index in range(33))), ACCOUNT_RULE)
    (policy,) = _by_rule(_access(_policy(_strength(combinations=PHONE_ONLY))), POLICY_RULE)
    for finding in (accounts, policy):
        for words in ("Microsoft-provided", "1 February 2027", "1 July 2027", "Auditex does not read whether"):
            assert words in finding["impact"], (finding["rule_id"], words)
    assert accounts["impact"].startswith("33 accounts are affected; the first 25 are listed.")
