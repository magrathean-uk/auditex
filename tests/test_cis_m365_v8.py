from __future__ import annotations

import pytest

from azure_tenant_audit.baselines import build_baseline_alignment
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

_REVIEW_RULE = "consent_policy.cis_v8_admin_consent_safeguards_missing"
_DISABLED_RULE = "consent_policy.admin_consent_workflow_disabled"
_READ = [{"collector": "consent_policy", "coverage_status": "complete_exact_scope"}]
_REVIEWERS = [{"query": "/users/synthetic-reviewer", "queryType": "MicrosoftGraph"}]


@pytest.mark.parametrize(("setting", "expected"), [
    ("everyone", "fail"),
    ("adminsGuestInvitersAndAllMembers", "fail"),
    ("adminsAndGuestInviters", "pass"),
    ("unknownFutureValue", "not_assessed"),
])
def test_saved_guest_invite_evidence_drives_both_control_versions(setting, expected):
    snapshot = {"external_identity_objects": {"records": [
        {"source_name": "authorizationPolicy", "allow_invites_from": setting},
    ]}}
    coverage = [{"collector": "external_identity", "coverage_status": "complete_exact_scope"}]
    alignment = build_baseline_alignment([], normalized_snapshot=snapshot, coverage_ledger=coverage)
    for version in ("cis_m365_v7", "cis_m365_v8"):
        control, = [row for row in alignment["frameworks"][version]["controls"] if row["control_id"] == "5.1.6.3"]
        assert control["status"] == expected


@pytest.mark.parametrize(("settings", "finding", "v7", "v8"), [
    ({"isEnabled": False}, _DISABLED_RULE, "fail", "fail"),
    ({"isEnabled": True}, None, "pass", "not_assessed"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": [None]}, None, "pass", "not_assessed"),
    ({"isEnabled": True, "notifyReviewers": False, "reviewers": _REVIEWERS}, _REVIEW_RULE, "pass", "fail"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": []}, _REVIEW_RULE, "pass", "fail"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": _REVIEWERS}, None, "pass", "pass"),
])
@pytest.mark.parametrize("retain_findings", [True, False])
def test_admin_consent_review_requirements_are_version_specific(settings, finding, v7, v8, retain_findings):
    snapshot = build_normalized_snapshot(
        tenant_name="synthetic", run_id="example",
        collector_payloads={"consent_policy": {"adminConsentRequestPolicy": settings}},
    )
    findings = build_findings([], normalized_snapshot=snapshot)
    assert [row["rule_id"] for row in findings if row["rule_id"] in {_REVIEW_RULE, _DISABLED_RULE}] == (
        [finding] if finding else []
    )
    assert "synthetic-reviewer" not in str(snapshot["consent_policy_objects"])
    frameworks = build_baseline_alignment(
        findings if retain_findings else [], normalized_snapshot=snapshot, coverage_ledger=_READ
    )["frameworks"]
    for version, expected in (("cis_m365_v7", v7), ("cis_m365_v8", v8)):
        control, = [row for row in frameworks[version]["controls"] if row["control_id"] == "5.1.5.2"]
        assert control["status"] == expected


@pytest.mark.parametrize(("assignments", "expected"), [
    ([], "pass"),
    (["ManagePermissionGrantsForSelf.microsoft-user-default-legacy"], "fail"),
    (["ManagePermissionGrantsForSelf.microsoft-user-default-low"], "fail"),
    (["ManagePermissionGrantsForSelf.synthetic-custom"], "not_assessed"),
])
def test_saved_user_consent_evidence_retains_its_verdict(assignments, expected):
    snapshot = build_normalized_snapshot(
        tenant_name="synthetic", run_id="example",
        collector_payloads={"consent_policy": {"authorizationPolicy": {
            "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": assignments},
        }}},
    )

    frameworks = build_baseline_alignment([], normalized_snapshot=snapshot, coverage_ledger=_READ)["frameworks"]

    for version in ("cis_m365_v7", "cis_m365_v8"):
        control, = [row for row in frameworks[version]["controls"] if row["control_id"] == "5.1.5.1"]
        assert control["status"] == expected


def test_a_saved_admin_consent_switch_with_an_unreadable_second_row_does_not_pass():
    snapshot = build_normalized_snapshot(
        tenant_name="synthetic", run_id="example",
        collector_payloads={"consent_policy": {"adminConsentRequestPolicy": {"value": [
            {"id": "old-good-row", "isEnabled": True, "notifyReviewers": True, "reviewers": _REVIEWERS},
            {"id": "unreadable-switch", "notifyReviewers": True, "reviewers": _REVIEWERS},
        ]}}},
    )

    frameworks = build_baseline_alignment([], normalized_snapshot=snapshot, coverage_ledger=_READ)["frameworks"]

    for version in ("cis_m365_v7", "cis_m365_v8"):
        control, = [row for row in frameworks[version]["controls"] if row["control_id"] == "5.1.5.2"]
        assert control["status"] == "not_assessed"


def test_saved_consent_evidence_does_not_reopen_a_waived_finding():
    snapshot = build_normalized_snapshot(
        tenant_name="synthetic", run_id="example",
        collector_payloads={"consent_policy": {"adminConsentRequestPolicy": {
            "isEnabled": True, "notifyReviewers": False, "reviewers": _REVIEWERS,
        }}},
    )
    findings = [{**row, "status": "accepted_risk"} for row in build_findings([], normalized_snapshot=snapshot)]

    frameworks = build_baseline_alignment(findings, normalized_snapshot=snapshot, coverage_ledger=_READ)["frameworks"]

    control, = [row for row in frameworks["cis_m365_v8"]["controls"] if row["control_id"] == "5.1.5.2"]
    assert control["status"] == "accepted_risk"

