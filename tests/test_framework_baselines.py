"""Baseline framework keys, verified mappings, alignment, Secure Score, and rule packs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex import cli as auditex_cli
from auditex.report_exports import _render_csv
from auditex.rules import build_rule_packs, list_rule_inventory, list_rule_packs
from azure_tenant_audit.baselines import (
    BASELINE_FRAMEWORK_KEYS,
    build_baseline_alignment,
    build_secure_score_reconciliation,
    latest_secure_score,
)
from azure_tenant_audit.contracts import (
    _KNOWN_FRAMEWORK_KEYS,
    _validate_finding_framework_mappings,
)
from azure_tenant_audit.findings import build_findings, build_report_pack
from azure_tenant_audit.normalize import build_normalized_snapshot

_REPO = Path(__file__).resolve().parent.parent
_CATALOG = json.loads((_REPO / "configs" / "framework-catalog.json").read_text(encoding="utf-8"))
_MAPPINGS = {
    key: value
    for key, value in json.loads((_REPO / "configs" / "control-mappings.json").read_text(encoding="utf-8")).items()
    if not key.startswith("_")
}
_TEMPLATES = json.loads((_REPO / "configs" / "finding-templates.json").read_text(encoding="utf-8"))
_DIAGNOSTIC_RULES = {
    "collector.issue.permission",
    "ca.enforcement_unverified",
    "ca.break_glass_exclusion_unverified",
    "ca.strength_sms_voice_only_unverified",
    "consent_policy.user_consent_unverified",
    "identity.admin_set_unverified",
    "identity.mfa_phone_only_unverified",
    "reports_usage.concealed_names",
    "collector.issue.service",
    "collector.issue.collector",
    "coverage.gap",
    "service_health.active_service_issue",
}

# Rules with a verified control in each benchmark. Adding a rule here (or
# removing one) is a deliberate mapping change: update
# docs/reference/framework-mappings.md and configs/framework-catalog.json too.
_EXPECTED_CIS_V7 = {
    "ca.admin_mfa_not_enforced",
    "ca.admin_mfa_role_set_incomplete",
    "ca.legacy_auth_not_blocked",
    "ca.mfa_not_enforced",
    "ca.mfa_split_across_policies",
    "consent_policy.admin_consent_workflow_disabled",
    "consent_policy.app_password_lifetime_not_capped",
    "consent_policy.user_consent_limited",
    "consent_policy.user_consent_unrestricted",
    "dns_posture.dkim_missing",
    "dns_posture.dmarc_missing",
    "dns_posture.dmarc_multiple_records",
    "dns_posture.dmarc_monitor_only",
    "dns_posture.dmarc_pct_partial",
    "dns_posture.dmarc_policy_invalid",
    "dns_posture.dmarc_rua_invalid",
    "dns_posture.dmarc_rua_missing",
    "dns_posture.dmarc_ruf_missing",
    "dns_posture.spf_missing",
    "dns_posture.spf_multiple_records",
    "dns_posture.spf_passthrough",
    "exchange.dkim_signing_disabled",
    "exchange.remote_domain_auto_forward_enabled",
    "exchange.transport_external_redirect",
    "external_identity.broad_guest_invite_policy",
    "identity.admin_holds_productivity_licence",
    "identity.global_admin_mfa_not_registered",
    "identity.global_admin_singleton",
    "identity.global_admin_sprawl",
    "identity.privileged_mfa_not_registered",
    "identity.user_mfa_not_registered",
    "sharepoint.external_sharing_broad",
    "sharepoint.default_link_type_broad",
    "sharepoint.sharing_domains_unrestricted",
}
_EXPECTED_CIS_V8 = {
    "ca.cis_v8_mfa_strength_not_enforced": ["5.2.2.1"],
    "ca.cis_v8_phishing_resistant_mfa_not_enforced": ["5.2.2.2"],
    "consent_policy.admin_consent_workflow_disabled": ["5.1.5.2"],
    "consent_policy.cis_v8_admin_consent_safeguards_missing": ["5.1.5.2"],
    "consent_policy.user_consent_limited": ["5.1.5.1"],
    "consent_policy.user_consent_unrestricted": ["5.1.5.1"],
    "external_identity.broad_guest_invite_policy": ["5.1.6.3"],
    "identity.cis_v8_global_admin_count_outside_range": ["1.1.3"],
    "sharepoint.cis_v8_default_link_scope_broad": ["7.2.6"],
    "sharepoint.cis_v8_domain_allowlist_required": ["7.2.5"],
    "sharepoint.external_sharing_broad": ["7.2.2"],
}
_EXPECTED_SECURE_SCORE = {
    "app_consent.high_privilege",
    "ca.admin_mfa_not_enforced",
    "ca.legacy_auth_not_blocked",
    "ca.mfa_not_enforced",
    "consent_policy.admin_consent_workflow_disabled",
    "consent_policy.user_consent_limited",
    "consent_policy.user_consent_unrestricted",
    "dns_posture.spf_missing",
    "dns_posture.spf_multiple_records",
    "dns_posture.spf_passthrough",
    "exchange.remote_domain_auto_forward_enabled",
    "exchange.transport_external_redirect",
    "identity.global_admin_singleton",
    "identity.global_admin_sprawl",
    "identity.user_mfa_not_registered",
    "mailbox_forwarding.external_inbox_rule",
    "sharepoint.broad_link",
    "sharepoint.external_principal",
}


def _rules_with(key: str) -> set[str]:
    return {rule_id for rule_id, mapping in _MAPPINGS.items() if mapping.get(key)}


def test_catalog_lists_exactly_the_known_framework_keys() -> None:
    assert set(_CATALOG["frameworks"]) == set(_KNOWN_FRAMEWORK_KEYS)
    for key in BASELINE_FRAMEWORK_KEYS:
        entry = _CATALOG["frameworks"][key]
        assert entry["version"] and entry["published"] and entry["sources"], key
        assert all(url.startswith("https://") for url in entry["sources"]), key
    assert _CATALOG["frameworks"]["cis_m365_v3"]["status"] == "deprecated"
    assert _CATALOG["frameworks"]["cis_m365_v3"]["replaced_by"] == "cis_m365_v7"


def test_cisa_catalog_matches_verified_v2_release() -> None:
    entry = _CATALOG["frameworks"]["cisa_scuba"]
    assert entry["version"] == "ScubaGear v2.0.0 baselines"
    assert entry["published"] == "2026-10-22"
    assert entry["sources"] == [
        "https://github.com/cisagov/ScubaGear/releases/tag/v2.0.0",
        "https://github.com/cisagov/ScubaGear/tree/v2.0.0/PowerShell/ScubaGear/baselines",
        "https://github.com/cisagov/ScubaGear/releases/download/v2.0.0/ScubaBaselines.json",
    ]
    # Verified against the release asset and tagged baseline headings.
    expected = {
        "MS.AAD.1.1v1", "MS.AAD.3.1v1", "MS.AAD.3.2v2", "MS.AAD.3.6v1",
        "MS.AAD.5.2v1", "MS.AAD.5.3v1", "MS.AAD.7.1v1", "MS.AAD.7.2v1", "MS.AAD.8.2v1",
        "MS.EXO.1.1v2", "MS.EXO.2.2v3", "MS.EXO.3.1v1", "MS.EXO.4.1v1",
        "MS.EXO.4.2v1", "MS.EXO.4.4v1", "MS.SHAREPOINT.1.1v1",
        "MS.SHAREPOINT.1.3v1", "MS.SHAREPOINT.2.1v1",
    }
    assert set(entry["controls"]) == expected
    emitted = {control for mapping in _MAPPINGS.values() for control in mapping.get("cisa_scuba", [])}
    assert emitted <= expected


@pytest.mark.parametrize("framework", BASELINE_FRAMEWORK_KEYS)
def test_baseline_mappings_only_use_verified_catalog_ids(framework: str) -> None:
    verified = set(_CATALOG["frameworks"][framework]["controls"])
    for rule_id, mapping in _MAPPINGS.items():
        unknown = sorted(set(mapping.get(framework) or []) - verified)
        assert not unknown, f"{rule_id}: {framework} ids {unknown} are not in configs/framework-catalog.json"


def test_shipped_mappings_do_not_emit_deprecated_cis_v3() -> None:
    assert not _rules_with("cis_m365_v3")


def test_diagnostic_rules_claim_no_benchmark_controls() -> None:
    for rule_id in _DIAGNOSTIC_RULES:
        mapping = _MAPPINGS[rule_id]
        claimed = [key for key in (*BASELINE_FRAMEWORK_KEYS, "cis_m365_v3") if mapping.get(key)]
        assert not claimed, f"{rule_id} claims {claimed}"


def test_mapping_completeness_for_verified_benchmarks() -> None:
    assert _rules_with("cis_m365_v7") == _EXPECTED_CIS_V7
    assert {rule: _MAPPINGS[rule]["cis_m365_v8"] for rule in _rules_with("cis_m365_v8")} == _EXPECTED_CIS_V8
    assert _rules_with("ms_secure_score") == _EXPECTED_SECURE_SCORE
    # Every non-diagnostic rule either has a verified CIS control or a
    # Microsoft framework anchor (Zero Trust pillar or MCSB control), except
    # BIMI, which has no Microsoft or CIS counterpart. What still depends on SMS
    # and voice is information about a change Microsoft makes later: it fails no
    # control today, so those rules claim none.
    unanchored = {"dns_posture.bimi_logo_insecure", "ca.strength_sms_voice_only", "identity.mfa_phone_only"}
    for rule_id in set(_MAPPINGS) - _DIAGNOSTIC_RULES - unanchored:
        mapping = _MAPPINGS[rule_id]
        assert any(mapping.get(key) for key in ("cis_m365_v7", "cis_m365_v8", "ms_zero_trust", "mcsb")), rule_id
    assert set(_MAPPINGS) == {key for key in _TEMPLATES if not key.startswith("_")}


def test_corrected_cis_numbers_for_email_authentication() -> None:
    assert _MAPPINGS["dns_posture.spf_missing"]["cis_m365_v7"] == ["2.1.8"]
    assert _MAPPINGS["dns_posture.dkim_missing"]["cis_m365_v7"] == ["2.1.9"]
    assert _MAPPINGS["dns_posture.dmarc_missing"]["cis_m365_v7"] == ["2.1.10"]
    # A domain without one effective record has no policy and names no report address either.
    for rule in ("dns_posture.dmarc_missing", "dns_posture.dmarc_multiple_records"):
        assert _MAPPINGS[rule]["cisa_scuba"] == ["MS.EXO.4.1v1", "MS.EXO.4.2v1", "MS.EXO.4.4v1"]
    # CIS v7.0.0 lists rua and ruf among its audit criteria for 2.1.10, SCuBA asks for both contacts. No Zero Trust pillar:
    # a missing address for failure reports must not fail a whole pillar.
    ruf = _MAPPINGS["dns_posture.dmarc_ruf_missing"]
    assert ruf["cis_m365_v7"] == ["2.1.10"] and ruf["cisa_scuba"] == ["MS.EXO.4.4v1"]
    assert set(ruf) == {"cis_m365_v7", "cisa_scuba", "nist_800_53", "iso_27001"}


def _finding(mappings: dict) -> dict:
    return {"id": "f-1", "rule_id": "x.y", "framework_mappings": mappings}


def test_contract_accepts_new_framework_keys() -> None:
    issues: list[dict] = []
    _validate_finding_framework_mappings(
        [
            _finding(
                {
                    "cis_m365_v7": ["5.2.2.1"],
                    "cisa_scuba": ["MS.AAD.3.6v1"],
                    "ms_secure_score": ["AdminMFAV2"],
                    "ms_zero_trust": ["identities"],
                    "mcsb": ["IM-6"],
                    "cyber_essentials": ["ce.uac.mfa_cloud_services"],
                    "cis_m365_v3": ["1.1.1"],
                }
            )
        ],
        issues,
    )
    assert issues == []


def test_contract_rejects_unknown_framework_key() -> None:
    issues: list[dict] = []
    _validate_finding_framework_mappings([_finding({"cis_m365_v9": ["1.1"]})], issues)
    assert [issue["code"] for issue in issues] == ["unknown_framework_mapping_key"]


def _secure_score_snapshot(
    current: float = 30.0, maximum: float = 100.0, extra_payloads: dict | None = None
) -> dict:
    payloads = {
        "defender": {
            "secureScores": {
                "value": [
                    {
                        "id": "score-old",
                        "currentScore": 90.0,
                        "maxScore": 100.0,
                        "createdDateTime": "2026-09-01T00:00:00Z",
                        "controlScores": [],
                    },
                    {
                        "id": "score-new",
                        "currentScore": current,
                        "maxScore": maximum,
                        "createdDateTime": "2026-10-01T00:00:00Z",
                        "controlScores": [
                            {"controlName": "AdminMFAV2", "controlCategory": "Identity", "score": 0.0},
                            {"controlName": "MFARegistrationV2", "controlCategory": "Identity", "score": 9.0},
                            {"controlName": "OneAdmin", "controlCategory": "Identity", "score": 2.0},
                            {"controlName": "aad_admin_consent_workflow", "controlCategory": "Apps", "score": 0.0},
                        ],
                    },
                ]
            },
            "secureScoreControlProfiles": {
                "value": [
                    {"id": "AdminMFAV2", "title": "Admin MFA", "maxScore": 10.0, "service": "AzureAD"},
                    {"id": "MFARegistrationV2", "title": "User MFA", "maxScore": 9.0, "service": "AzureAD"},
                    {"id": "OneAdmin", "title": "More than one GA", "maxScore": 2.0, "service": "AzureAD"},
                    {"id": "aad_admin_consent_workflow", "title": "Consent workflow", "maxScore": 1.0},
                ]
            },
        }
    }
    payloads.update(extra_payloads or {})
    return build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)


def _clean_dns_payload() -> dict:
    """A fully evaluated domain: resolver answered, SPF, DMARC, DKIM, MTA-STS and TLS-RPT all published."""
    return {
        "dns_posture": {
            "domainPosture": {
                "value": [
                    {
                        "domain": "contoso.com",
                        "spf": {"present": True, "all_qualifier": "-", "mechanisms": ["include:spf.protection.outlook.com"]},
                        "dmarc": {"present": True, "policy": "reject", "pct": 100},
                        "dkim": {"selectors_present": ["selector1"], "selectors_missing": []},
                        "mta_sts": {"dns_present": True, "policy": {"fetch_status": "ok", "mode": "enforce"}},
                        "tls_rpt": {"present": True},
                    }
                ]
            }
        }
    }


def test_secure_score_low_overall_finding_uses_latest_snapshot() -> None:
    snapshot = _secure_score_snapshot()
    assert snapshot["security_score_control_profiles"]["records"]
    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next(item for item in findings if item["rule_id"] == "secure_score.low_overall")
    assert finding["id"] == "secure_score:score-new:low_overall"
    assert finding["returned_value"] == "30/100 (30%)"
    assert finding["evidence_refs"][0]["artifact_path"] == "normalized/security_scores.json"
    assert finding["framework_mappings"]["mcsb"] == ["PV-2"]


@pytest.mark.parametrize(("current", "maximum", "returned"), [
    (49.9, 100, "49.9/100 (49.9%)"), (49.96, 100, "49.96/100 (under 50%)"), (499.5, 1000, "499.5/1000 (under 50%)"),
    (50, 100, None), (0.5, 1, None), (35.5, 71, None), (50.04, 100, None),
])
def test_secure_score_is_judged_before_it_is_rounded(current: float, maximum: float, returned: str | None) -> None:
    snapshot = _secure_score_snapshot(current=current)
    newest = max(snapshot["security_scores"]["records"], key=lambda record: str(record["created"]))
    newest["max_score"] = maximum
    findings = [item for item in build_findings([], normalized_snapshot=snapshot) if item["rule_id"] == "secure_score.low_overall"]
    assert [item["returned_value"] for item in findings] == ([returned] if returned else [])


def test_secure_score_at_or_above_half_emits_no_finding() -> None:
    findings = build_findings([], normalized_snapshot=_secure_score_snapshot(current=50.0))
    assert not [item for item in findings if item["rule_id"] == "secure_score.low_overall"]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("2026-10-01T01:00:00+02:00", "2026-10-01T00:00:00Z"),
        ("2026-10-01T00:00:00Z", "2026-10-01T00:00:00.005Z"),
        ("2026-10-01T01:00:00.000+01:00", "2026-10-01T00:00:00Z"),
        ("invalid timestamp", "2026-10-01T00:00:00Z"),
    ],
)
def test_latest_secure_score_orders_instants_before_using_the_id(older: str, newer: str, reverse: bool) -> None:
    snapshot = _secure_score_snapshot()
    records = snapshot["security_scores"]["records"]
    by_id = {row["id"]: row for row in records}
    first, second = by_id["score-old"], by_id["score-new"]
    first.update(id="a", created=older)
    second.update(id="b", created=newer)
    records[:] = [second, first] if reverse else [first, second]

    latest = latest_secure_score(snapshot)
    assert latest is not None
    assert latest["record"] is second
    assert latest["current_score"] == 30.0

    second["current_score"] = "unavailable"
    assert latest_secure_score(snapshot) is None


def test_secure_score_without_a_readable_timestamp_is_unavailable() -> None:
    snapshot = _secure_score_snapshot()
    for row in snapshot["security_scores"]["records"]:
        row["created"] = "invalid"
    assert latest_secure_score(snapshot) is None


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(
    ("scores", "maxima", "expected"),
    [
        ([0, 0], [10, 10], (0.0, 10.0, "not_implemented")),
        ([10, 10], [10], (10.0, 10.0, "implemented")),
        ([0, 10], [10], (None, 10.0, "no_data")),
        ([10], [9, 10], (None, None, "no_data")),
        ([11], [10], (None, 10.0, "no_data")),
        ([-1], [10], (None, 10.0, "no_data")),
        (["NaN"], [10], (None, 10.0, "no_data")),
        (["Infinity"], [10], (None, 10.0, "no_data")),
        ([True], [10], (None, 10.0, "no_data")),
        ([2], ["Infinity"], (None, None, "no_data")),
    ],
)
def test_secure_score_control_readings_reject_conflicts_and_invalid_values(scores, maxima, expected, reverse):
    snapshot = _secure_score_snapshot()
    latest = latest_secure_score(snapshot)
    assert latest is not None
    latest["record"]["control_scores"] = [
        {"control_name": "AdminMFAV2", "score": score} for score in (scores[::-1] if reverse else scores)
    ]
    snapshot["security_score_control_profiles"]["records"] = [
        {"id": "AdminMFAV2", "max_score": maximum} for maximum in (maxima[::-1] if reverse else maxima)
    ]

    result = build_secure_score_reconciliation([], snapshot)
    row = next(row for row in result["controls"] if row["control_profile_id"] == "AdminMFAV2")
    assert (row["microsoft_score"], row["microsoft_max_score"], row["microsoft_state"]) == expected
    if expected[-1] == "no_data":
        assert row["agreement"] == "no_microsoft_data"


def test_secure_score_reconciliation_from_synthetic_snapshot() -> None:
    snapshot = _secure_score_snapshot()
    findings = [
        # AdminMFAV2 is about MFA being required of administrators, which ca.admin_mfa_not_enforced judges.
        {"id": "conditional_access:administrator_mfa_not_enforced", "rule_id": "ca.admin_mfa_not_enforced", "status": "open"},
        {"id": "identity:user_mfa:1", "rule_id": "identity.user_mfa_not_registered", "status": "open"},
    ]
    result = build_secure_score_reconciliation(findings, snapshot, control_statuses={"OneAdmin": "pass"})
    assert result["available"] is True
    assert result["overall"]["id"] == "score-new"
    assert result["overall"]["percentage"] == 30.0
    rows = {row["control_profile_id"]: row for row in result["controls"]}
    assert rows["AdminMFAV2"]["microsoft_score"] == 0.0
    assert rows["AdminMFAV2"]["microsoft_max_score"] == 10.0
    assert rows["AdminMFAV2"]["microsoft_state"] == "not_implemented"
    assert rows["AdminMFAV2"]["agreement"] == "agrees"
    # Microsoft scores user MFA as complete but Auditex still sees a gap.
    assert rows["MFARegistrationV2"]["microsoft_state"] == "implemented"
    assert rows["MFARegistrationV2"]["agreement"] == "auditex_only"
    assert rows["OneAdmin"]["agreement"] == "agrees"
    assert rows["aad_admin_consent_workflow"]["agreement"] == "microsoft_only"
    assert rows["mdo_blockmailforward"]["agreement"] == "no_microsoft_data"
    assert set(rows) >= {
        "AdminMFAV2",
        "MFARegistrationV2",
        "OneAdmin",
        "RoleOverlap",
        "IntegratedApps",
        "exo_SPF_records_for_all_domains",
    }


def test_secure_score_reconciliation_does_not_confirm_what_was_not_checked() -> None:
    def row(control_id: str, status: str) -> tuple[str, str]:
        result = build_secure_score_reconciliation([], _secure_score_snapshot(), control_statuses={control_id: status})
        (found,) = [item for item in result["controls"] if item["control_profile_id"] == control_id]
        return found["auditex_state"], found["agreement"]

    # Microsoft scores OneAdmin as implemented and AdminMFAV2 as not implemented.
    assert row("OneAdmin", "pass") == ("no_finding", "agrees")
    assert row("OneAdmin", "not_assessed") == ("not_assessed", "auditex_not_assessed")
    assert row("AdminMFAV2", "not_assessed") == ("not_assessed", "microsoft_only")
    assert row("OneAdmin", "accepted_risk") == ("accepted_risk", "auditex_only")
    assert row("AdminMFAV2", "accepted_risk") == ("accepted_risk", "agrees")
    # The report uses the statuses of the framework table: here no collector ran.
    alignment = build_baseline_alignment([], normalized_snapshot=_secure_score_snapshot())
    states = {item["control_profile_id"]: item["agreement"] for item in alignment["secure_score"]["controls"]}
    assert states["OneAdmin"] == "auditex_not_assessed"


def test_baseline_alignment_shape_in_report_pack() -> None:
    snapshot = _secure_score_snapshot(extra_payloads=_clean_dns_payload())
    findings = build_findings([], normalized_snapshot=snapshot)
    findings.append(
        {
            "id": "dns_posture:contoso.com:dmarc_missing",
            "rule_id": "dns_posture.dmarc_missing",
            "status": "open",
            "severity": "high",
            "framework_mappings": _MAPPINGS["dns_posture.dmarc_missing"],
        }
    )
    findings.append(
        {"id": "dns_posture:contoso.com:dkim_missing", "rule_id": "dns_posture.dkim_missing", "status": "accepted_risk"}
    )
    coverage_ledger = [
        {"collector": "dns_posture", "coverage_status": "complete_exact_scope"},
        {"collector": "identity", "coverage_status": "blocked_permission"},
    ]
    report = build_report_pack(
        tenant_name="acme",
        overall_status="ok",
        findings=findings,
        evidence_paths=[],
        normalized_snapshot=snapshot,
        coverage_ledger=coverage_ledger,
    )
    alignment = report["baseline_alignment"]
    assert alignment["schema_version"]
    assert alignment["assessed_collectors"] == ["dns_posture"]
    assert set(alignment["frameworks"]) == set(BASELINE_FRAMEWORK_KEYS)
    cis = alignment["frameworks"]["cis_m365_v7"]
    assert cis["version"] == "7.0.0"
    assert set(cis["status_counts"]) == {"fail", "accepted_risk", "pass", "not_assessed"}
    controls = {row["control_id"]: row for row in cis["controls"]}
    assert controls["2.1.10"]["status"] == "fail"
    assert controls["2.1.10"]["finding_ids"] == ["dns_posture:contoso.com:dmarc_missing"]
    assert controls["2.1.9"]["status"] == "accepted_risk"
    assert controls["2.1.8"]["status"] == "pass"
    assert controls["1.1.3"]["status"] == "not_assessed"
    for row in cis["controls"]:
        assert set(row) == {"control_id", "title", "status", "rule_ids", "rule_statuses", "open_finding_count", "finding_ids"}
    assert alignment["secure_score"]["available"] is True
    assert alignment["secure_score"]["controls"]


def test_baseline_alignment_without_coverage_marks_controls_not_assessed() -> None:
    alignment = build_baseline_alignment([])
    statuses = {row["status"] for fw in alignment["frameworks"].values() for row in fw["controls"]}
    assert statuses == {"not_assessed"}
    assert alignment["secure_score"]["available"] is False


def test_every_rule_belongs_to_at_least_one_pack() -> None:
    packs = list_rule_packs()
    members = {rule for pack in packs for rule in pack["rules"]}
    rule_ids = {row["name"] for row in list_rule_inventory()} - {"response.blocked"}
    assert set(_TEMPLATES) <= members
    assert rule_ids <= members, sorted(rule_ids - members)
    names = {pack["name"] for pack in packs}
    assert {f"framework.{key}" for key in BASELINE_FRAMEWORK_KEYS} <= names
    assert "m365.identity" in names


def test_committed_rule_packs_match_generator() -> None:
    assert list_rule_packs() == sorted(build_rule_packs(), key=lambda row: row["name"]), (
        "configs/rule-packs.json is stale; run python3 scripts/generate-rule-packs.py"
    )


def test_rules_packs_cli_filters_by_kind(capsys) -> None:
    assert auditex_cli.main(["rules", "packs", "--kind", "framework"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == len(payload["packs"]) > 0
    assert {pack["kind"] for pack in payload["packs"]} == {"framework"}


def test_csv_export_carries_framework_mappings() -> None:
    output = _render_csv(
        {"findings": [{"id": "a", "severity": "high", "framework_mappings": {"cis_m365_v7": ["2.1.10"]}}]}
    )
    assert "cis_m365_v7" in output.splitlines()[1]
