"""Replay the AAD rows of the SCuBA parity regressions (plan D11): each row is a minimised tenant on which a triage
fix changed our verdict. ``was`` is the verdict before the fix; the row must now give ``expect``."""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from auditex.scubagear_export import assess_export_in_memory

ROWS = Path(__file__).parent / "fixtures" / "scuba-parity-regressions" / "aad.jsonl"


def _rows() -> list[dict]:
    return [json.loads(line) for line in ROWS.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_rows_are_well_formed():
    rows = _rows()
    assert rows and len({row["id"] for row in rows}) == len(rows)
    for row in rows:
        assert set(row) == {"id", "policy", "path", "source", "input", "expect", "was"}
        assert row["policy"].startswith("MS.AAD.") and row["path"] == "export"
        assert row["expect"] != row["was"]


@pytest.mark.parametrize("row", _rows(), ids=lambda row: row["id"])
def test_regression_row_replays(row):
    got = assess_export_in_memory(row["input"], policies=[row["policy"]])[row["policy"]]
    assert {"verdict": got["verdict"], "reason_code": got["reason_code"]} == row["expect"]


# --- Review rank 2 (PARITY-PRODFIX): the T1 fixes must not let malformed export rows read met -----------------------

_ROWS = {row["id"]: row for row in _rows()}
_PRINCIPAL = "00000000-0000-4000-8000-000000000099"


def _verdict(document: dict, policy: str) -> tuple[str, str]:
    got = assess_export_in_memory(document, policies=[policy])[policy]
    return got["verdict"], got["reason_code"]


def _strength(**patch) -> dict:
    document = deepcopy(_ROWS["T1-R1"]["input"])
    document["conditional_access_policies"][0]["GrantControls"]["AuthenticationStrength"].update(patch)
    return document


@pytest.mark.parametrize("patch", [
    {"Id": {"Value": "00000000-0000-0000-0000-000000000004"}},    # object-valued Id (finding 3)
    {"Id": "not-a-guid"},
    {"DisplayName": ["Phishing-resistant MFA"]},
    {"PolicyType": "mystery"},
    {"RequirementsSatisfied": True},
    {"CreatedDateTime": {"DateTime": "2026-01-01"}},
    {"Mock": "value"},                                            # an unrecognised populated field
    {"CombinationConfigurations": [{"Id": "x"}]},
])
def test_unrecognised_or_mistyped_strength_metadata_withholds_aad_3_1(patch):
    assert _verdict(_strength(**patch), "MS.AAD.3.1v1") == (
        "not_assessed", "required_evidence_section_not_collected")


def test_the_full_real_strength_metadata_still_reads_met():
    document = _strength(Description="Phishing-resistant, passwordless methods", PolicyType="builtIn",
                         CreatedDateTime="/Date(1700000000000)/", ModifiedDateTime=None,
                         CombinationConfigurations=[], AdditionalProperties={})
    assert _verdict(document, "MS.AAD.3.1v1") == ("met", "policy_meets_requirement")


def _role(rules=None, assignments=None) -> dict:
    document = deepcopy(_ROWS["T1-R2"]["input"])
    role = document["privileged_roles"][0]
    if rules is not None:
        role["Rules"] = [rule for rule in role["Rules"] if rule["Id"].startswith(rules)]
    if assignments is not None:
        role["Assignments"] = assignments
    return document


@pytest.mark.parametrize("document", [
    _role(rules=("Enablement_", "AuthenticationContext_")),                   # placeholders only (finding 4)
    _role(assignments=[{"PrincipalId": _PRINCIPAL, "StartDateTime": {"x": 1}, "EndDateTime": None}]),
    _role(rules=("Enablement_",), assignments=[{"PrincipalId": _PRINCIPAL, "StartDateTime": {"x": 1},
                                                "EndDateTime": None}]),
    _role(assignments=[{"PrincipalId": _PRINCIPAL, "StartDateTime": "2026-01-01T00:00:00Z", "EndDateTime": None}]),
    _role(assignments=[{"PrincipalId": 7, "StartDateTime": None, "EndDateTime": None}]),
], ids=["placeholders_only", "object_date", "both", "iso_date", "principal_not_text"])
def test_a_role_failing_native_validation_is_not_evidence_for_aad_7(document):
    for policy in ("MS.AAD.7.5v1", "MS.AAD.7.6v1"):
        assert _verdict(document, policy) == ("not_assessed", "required_evidence_section_not_collected"), policy


def test_a_valid_role_with_typed_assignment_dates_still_decides():
    document = _role(assignments=[{"PrincipalId": _PRINCIPAL, "StartDateTime": "/Date(1700000000000)/",
                                   "EndDateTime": None}])
    assert _verdict(document, "MS.AAD.7.6v1") == ("met", "no_violation_found")
    assert _verdict(document, "MS.AAD.7.5v1") == ("met", "no_violation_found")


def test_aad_7_5_malformed_role_does_not_prove_every_assignment_is_eligible():
    from azure_tenant_audit.value_rules import assess

    sections = deepcopy(_ROWS["T1-R2"]["input"])
    sections["privileged_roles"][0]["Assignments"] = [
        {"PrincipalId": _PRINCIPAL, "StartDateTime": "/Date(1700000000000)/", "EndDateTime": None}
    ]
    sections["privileged_roles"].append(None)
    result = assess("MS.AAD.7.5v1", sections)
    assert (result["verdict"], result["reason_code"], result["cell"], result["cited_sections"]) == (
        "not_assessed", "data_unusable_item_value", "role_field_unusable", ["privileged_roles"])


def test_aad_7_5_dated_assignment_and_before_change_missing_start():
    from azure_tenant_audit.value_rules import as_pack_response, assess

    sections = deepcopy(_ROWS["T1-R2"]["input"])
    assignment = {"PrincipalId": _PRINCIPAL, "StartDateTime": "/Date(1700000000000)/", "EndDateTime": None}
    sections["privileged_roles"][0]["Assignments"] = [assignment]
    result = assess("MS.AAD.7.5v1", sections)
    assert (result["verdict"], result["reason_code"], result["cell"], result["cited_sections"]) == (
        "met", "no_violation_found", "all_clear", None)
    claim = as_pack_response(result, "Shall", ["privileged_roles", "service_plans"])["claims"][0]
    assert claim == {"id": "requirement_met", "status": "confirmed", "value": True,
                     "evidence_ids": ["e0", "e1", "e2"]}
    del assignment["StartDateTime"]
    result = assess("MS.AAD.7.5v1", sections)
    assert (result["verdict"], result["reason_code"], result["cell"], result["cited_sections"]) == (
        "not_assessed", "data_unusable_item_value", "role_field_unusable", ["privileged_roles"])


@pytest.mark.parametrize("policy,violation", [
    ("MS.AAD.7.4v1", "permanent"),
    ("MS.AAD.7.6v1", "approval"),
    ("MS.AAD.7.7v1", "assignment"),
    ("MS.AAD.7.8v1", "activation"),
    ("MS.AAD.7.9v1", "other_activation"),
])
@pytest.mark.parametrize("junk", [None, "x"])
def test_malformed_role_cannot_confirm_clean_roles_but_violation_wins(policy, violation, junk):
    from azure_tenant_audit.value_rules import assess

    sections = deepcopy(_ROWS["T1-R2"]["input"])
    sections["scuba_config"] = {}
    ga = sections["privileged_roles"][0]
    ga["Assignments"] = [{"PrincipalId": _PRINCIPAL, "EndDateTime": "dated"}]
    labels = {"RuleSource": "role", "RuleSourceType": "Directory Role"}
    ga["Rules"] = [
        {"Id": "Approval_EndUser_Assignment", "Setting": {"IsApprovalRequired": True}, **labels},
        {"Id": "Notification_Admin_Admin_Assignment", "NotificationRecipients": ["admin"], **labels},
        {"Id": "Notification_Admin_Admin_Eligibility", "NotificationRecipients": ["admin"], **labels},
        {"Id": "Notification_Admin_EndUser_Assignment", "NotificationType": "Email",
         "NotificationRecipients": ["admin"], **labels},
    ]
    other = deepcopy(ga)
    other["DisplayName"] = "Other role"
    sections["privileged_roles"] = [ga, other, junk]
    result = assess(policy, sections)
    cited = ["privileged_roles", "scuba_config"] if policy == "MS.AAD.7.4v1" else ["privileged_roles"]
    assert (result["verdict"], result["reason_code"], result["cell"], result["cited_sections"]) == (
        "not_assessed", "data_unusable_item_value", "role_field_unusable", cited)

    if violation == "permanent":
        ga["Assignments"][0]["EndDateTime"] = None
    elif violation == "approval":
        ga["Rules"][0]["Setting"]["IsApprovalRequired"] = False
    elif violation == "assignment":
        ga["Rules"][1]["NotificationRecipients"] = []
    elif violation == "activation":
        ga["Rules"][3]["NotificationRecipients"] = []
    else:
        other["Rules"][3]["NotificationRecipients"] = []
    result = assess(policy, sections)
    assert (result["verdict"], result["reason_code"], result["cell"], result["cited_sections"]) == (
        "not_met", "violation_found", "role_flagged", None)


# These synthetic inputs were replayed through both the pinned oracle and tagged Rego.
# The recorded upstream classes are literal observations, not Auditex-derived expectations.
_RELEASE_ROWS = Path(__file__).parent / "fixtures" / "scuba-parity-regressions" / "aad-release-v2.jsonl"


def _release_rows() -> list[dict]:
    return [json.loads(line) for line in _RELEASE_ROWS.read_text(encoding="utf-8").splitlines() if line.strip()]


@pytest.mark.parametrize("row", _release_rows(), ids=lambda row: row["id"])
def test_release_inputs_keep_the_pinned_auditex_answer(row):
    from azure_tenant_audit.value_rules import assess

    result = assess(row["policy"], deepcopy(row["sections"]))
    assert [result["verdict"], result["reason_code"]] == row["expect"]


def test_release_fixture_covers_the_tagged_input_boundaries():
    rows = {row["id"]: row for row in _release_rows()}
    assert set(rows) == {"v2-exemption-key", "missing-ApplicationRestrictions",
                         "missing-ServicePrincipalRestrictions", "p2-without-agent-licence", "agent-exclusion",
                         "agent-resource-normalisation"}
    assert rows["v2-exemption-key"]["policy"] == "MS.AAD.3.2v2"
    assert rows["missing-ApplicationRestrictions"]["policy"] == "MS.AAD.5.5v1"
    assert rows["missing-ServicePrincipalRestrictions"]["policy"] == "MS.AAD.5.5v1"
    assert rows["p2-without-agent-licence"]["policy"] == "MS.AAD.9.1v1"
    assert rows["agent-exclusion"]["policy"] == "MS.AAD.9.1v1"
    assert {key: (row["pinned_rego"], row["tagged_rego"]) for key, row in rows.items()} == {
        "v2-exemption-key": ("fail", "pass"),
        "missing-ApplicationRestrictions": ("pass", "fail"),
        "missing-ServicePrincipalRestrictions": ("pass", "fail"),
        "p2-without-agent-licence": ("fail", "manual"),
        "agent-exclusion": ("pass", "fail"),
        "agent-resource-normalisation": ("fail", "pass"),
    }


@pytest.mark.parametrize("cisa,auditex,category", [
    ("pass", "not_assessed", "auditex_not_assessed"),
    ("manual", "not_met", "auditex_decided"),
    ("fail", "met", "disagreement"),
])
def test_unproven_release_pairs_keep_their_actual_grade(cisa, auditex, category):
    from scripts.scuba_parity.compare import classify

    assert classify("MS.AAD.9.1v1", cisa, auditex, "synthetic_reason", [], ()) == (category, [])


@pytest.mark.parametrize("case,expected", [
    ("v2-exemption-key", ("met", "policy_meets_with_declared_exclusions")),
    ("missing-ApplicationRestrictions", ("met", "restriction_compliant")),
    ("missing-ServicePrincipalRestrictions", ("met", "restriction_compliant")),
    ("agent-exclusion", ("met", "policy_meets_requirement")),
])
def test_release_boundary_against_a_control_input(case, expected):
    from azure_tenant_audit.value_rules import assess

    row = next(row for row in _release_rows() if row["id"] == case)
    sections = deepcopy(row["sections"])
    if case == "v2-exemption-key":
        aad = sections["scuba_config"]["Aad"]
        aad["MS.AAD.3.2v1"] = aad.pop("MS.AAD.3.2v2")
    elif case.startswith("missing-"):
        scope = sections["default_app_management_policy"][0][case.removeprefix("missing-")]
        scope["PasswordCredentials"] = [{"RestrictionType": "passwordAddition", "State": "enabled",
                                        "RestrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z",
                                        "MaxLifetime": None}]
    else:
        sections["conditional_access_policies"][0]["Conditions"]["ClientApplications"][
            "ExcludeAgentIdServicePrincipals"] = []
    result = assess(row["policy"], sections)
    assert (result["verdict"], result["reason_code"]) == expected
