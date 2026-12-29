from __future__ import annotations

import pytest

from azure_tenant_audit.baselines import build_baseline_alignment
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

_REVIEW_RULE = "consent_policy.cis_v8_admin_consent_safeguards_missing"
_DISABLED_RULE = "consent_policy.admin_consent_workflow_disabled"
_READ = [{"collector": "consent_policy", "coverage_status": "complete_exact_scope"}]
_REVIEWERS = [{"query": "/users/synthetic-reviewer", "queryType": "MicrosoftGraph"}]


@pytest.mark.parametrize(("settings", "finding", "v7", "v8"), [
    ({"isEnabled": False}, _DISABLED_RULE, "fail", "fail"),
    ({"isEnabled": True}, None, "pass", "not_assessed"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": [None]}, None, "pass", "not_assessed"),
    ({"isEnabled": True, "notifyReviewers": False, "reviewers": _REVIEWERS}, _REVIEW_RULE, "pass", "fail"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": []}, _REVIEW_RULE, "pass", "fail"),
    ({"isEnabled": True, "notifyReviewers": True, "reviewers": _REVIEWERS}, None, "pass", "pass"),
])
def test_admin_consent_review_requirements_are_version_specific(settings, finding, v7, v8):
    snapshot = build_normalized_snapshot(
        tenant_name="synthetic", run_id="example",
        collector_payloads={"consent_policy": {"adminConsentRequestPolicy": settings}},
    )
    findings = build_findings([], normalized_snapshot=snapshot)
    assert [row["rule_id"] for row in findings if row["rule_id"] in {_REVIEW_RULE, _DISABLED_RULE}] == (
        [finding] if finding else []
    )
    assert "synthetic-reviewer" not in str(snapshot["consent_policy_objects"])
    frameworks = build_baseline_alignment(findings, normalized_snapshot=snapshot, coverage_ledger=_READ)["frameworks"]
    for version, expected in (("cis_m365_v7", v7), ("cis_m365_v8", v8)):
        control, = [row for row in frameworks[version]["controls"] if row["control_id"] == "5.1.5.2"]
        assert control["status"] == expected

