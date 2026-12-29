"""Offline run-path contract for Defender's in-memory rule evidence."""
from __future__ import annotations

import importlib
import json
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

from auditex.rule_assessment import canonical
from auditex.scuba_adapters_defender import (
    ADAPTERS,
    IPPS_SECTION_KEYS,
    SECTION_KEYS,
)
from auditex.scuba_projection import (
    NOT_COLLECTED,
    PACK_SHAPE_DIGESTS,
    Bundle,
    project_run,
)

SCOPE = (
    "SentTo", "SentToMemberOf", "RecipientDomainIs",
    "ExceptIfSentTo", "ExceptIfSentToMemberOf", "ExceptIfRecipientDomainIs",
)
CONTRACT = {
    "protection_policy_rules": ("eopProtectionPolicyRules", (
        "Identity", "State", "HostedContentFilterPolicy", "AntiPhishPolicy", "MalwareFilterPolicy", *SCOPE)),
    "atp_policy_rules": ("atpProtectionPolicyRules", ("Identity", "State", *SCOPE)),
    "built_in_protection_rules": ("atpBuiltInProtectionRules", (
        "Identity", "ExceptIfSentTo", "ExceptIfSentToMemberOf", "ExceptIfRecipientDomainIs")),
    "atp_policy_for_o365": ("atpPolicyForO365", ("Identity", "EnableATPForSPOTeamsODB")),
    "anti_malware_policies": ("malwareFilterPolicy", ("Identity", "EnableFileFilter", "FileTypes", "ZapEnabled")),
    "anti_malware_rules": ("malwareFilterRules", ("Identity", "State", "Priority", "MalwareFilterPolicy", *SCOPE)),
    "safe_attachment_policies": ("safeAttachmentPolicies", ("Identity", "Enable", "Action")),
    "safe_attachment_rules": ("safeAttachmentRules", ("Identity", "State", "Priority", "SafeAttachmentPolicy", *SCOPE)),
    "anti_phish_policies": ("antiPhishPolicies", (
        "Identity", "Name", "IsDefault", "Enabled", "EnableTargetedUserProtection", "TargetedUserProtectionAction",
        "EnableOrganizationDomainsProtection", "TargetedDomainProtectionAction", "EnableTargetedDomainsProtection",
        "TargetedDomainsToProtect", "EnableFirstContactSafetyTips", "EnableSimilarUsersSafetyTips",
        "EnableSimilarDomainsSafetyTips", "EnableUnusualCharactersSafetyTips", "EnableViaTag", "EnableUnauthenticatedSender")),
    "anti_phish_rules": ("antiPhishRules", ("Identity", "State", "AntiPhishPolicy", *SCOPE)),
    "hosted_content_filter_policies": ("hostedContentFilterPolicies", (
        "Identity", "IsDefault", "RecommendedPolicyType", "SpamAction", "HighConfidenceSpamAction",
        "PhishSpamAction", "HighConfidencePhishAction", "AllowedSenderDomains")),
    "hosted_content_filter_rules": ("hostedContentFilterRules", ("Identity", "State", "HostedContentFilterPolicy", *SCOPE)),
    "safe_links_policies": ("safeLinksPolicies", (
        "Identity", "EnableSafeLinksForEmail", "EnableSafeLinksForTeams", "EnableSafeLinksForOffice",
        "EnableForInternalSenders", "ScanUrls", "DeliverMessageAfterScan", "TrackClicks")),
    "safe_links_rules": ("safeLinksRules", ("Identity", "State", "Priority", "SafeLinksPolicy", *SCOPE)),
    "conn_filter": ("hostedConnectionFilterPolicy", ("Name", "IPAllowList", "EnableSafeList")),
    "admin_audit_log_config": ("adminAuditLogConfig", ("Identity", "UnifiedAuditLogIngestionEnabled")),
}
LIST_SECTIONS = tuple(CONTRACT)
DLP_LIMITS = ("ExchangeLocationLimitCount", "SharePointLocationLimitCount", "OneDriveLocationLimitCount",
              "TeamsLocationLimitCount", "EndpointDlpLocationLimitCount")
# Security & Compliance session reads (M08-T05): constructed rows below, no pack row is stored for them.
IPPS_CONTRACT = {
    "protection_alerts": ("protectionAlerts", ("Name", "Disabled")),
    "dlp_compliance_policies": ("dlpCompliancePolicies", (
        "Name", "Enabled", "Mode", "Workload", "ExchangeLocation", "SharePointLocation", "OneDriveLocation",
        "TeamsLocation", "EndpointDlpLocation", *DLP_LIMITS)),
    "dlp_compliance_rules": ("dlpComplianceRules", (
        "Name", "ParentPolicyName", "Disabled", "IsAdvancedRule", "AdvancedRule", "ContentContainsSensitiveInformation",
        "BlockAccess", "BlockAccessScope", "NotifyUser", "NotifyUserType")),
}
UNOBSERVED = {"version": 1, "state": "not_collected"}


def rule_rows(section, rows):
    """Projected rule rows: anti-phish rows also carry a private TargetedUsersCoverage (absent: not_collected), and a
    Safe Attachments policy read without its Enable flag says so with a null."""
    if section == "safe_attachment_policies":
        return [{"Enable": None, **row} for row in rows]
    if section != "anti_phish_policies":
        return rows
    return [{**row, "TargetedUsersCoverage": UNOBSERVED} for row in rows]
RULE_SECTIONS = tuple(section for section, (_, keys) in CONTRACT.items() if "ExceptIfSentTo" in keys)
ATP_SECTIONS = ("atp_policy_for_o365", "atp_policy_rules")


def write(root, path, payload):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def _operation_envelope(rows, **metadata):
    return {"value": rows, "status": "ok", **metadata}


def operation(root, name, rows, **metadata):
    path = root / "raw/exchange_policy.json"
    payload = json.loads(path.read_text()) if path.exists() else {}
    payload[name] = _operation_envelope(rows, **metadata)
    write(root, "raw/exchange_policy.json", payload)


@pytest.fixture(scope="module")
def fixture_document():
    return json.loads((Path(__file__).parent / "fixtures/defender/exchange-defender-ops.json").read_text())


@pytest.fixture(scope="module")
def cases(fixture_document):
    # Store only verbatim, traceable vector objects. Adapter edge cases are local
    # constructions, so they cannot accidentally copy an unidentified pack row.
    result = {}
    for name, payload in fixture_document.items():
        if name == "_meta":
            continue
        good = deepcopy(payload["good"])
        absent = deepcopy(good[:1])
        absent[0].pop("ExceptIfSentTo", None)
        integer = deepcopy(good[:1])
        if "State" in integer[0]:
            integer[0]["State"] = 1
        result[name] = {
            "good": good,
            "empty": [],
            "absent_exceptif": absent,
            "enum_as_int": integer,
            "error_row": [{"error": "Synthetic failure", "error_class": "command_error"}],
        }
    return result


def test_fixture_provenance_covers_every_stored_row(fixture_document, cases):
    meta = fixture_document["_meta"]
    assert meta["provenance"] == (
        "constructed rows and pack train and validation rows from v3.9.1; "
        "held-out test and pilot rows excluded"
    )
    assert meta["spec_version"] == "v3.9.1 FINAL"
    assert meta["source"] == "value-rules-v391/vectors.jsonl"
    assert len(meta["source_sha256"]) == 64
    assert set(meta["rows"]) == set(cases) == set(meta["before"]["rows"])
    counts = Counter()
    before_counts = Counter()
    for section, (name, _) in CONTRACT.items():
        assert set(fixture_document[name]) == {"good"}
        rows = fixture_document[name]["good"]
        origins = meta["rows"][name]
        before = meta["before"]["rows"][name]
        assert len(origins) == len(rows) == len(before["good"])
        assert set(before) == set(cases[name])
        for variant, originals in before.items():
            assert len(originals) == len(cases[name][variant])
            before_counts.update(record["source_kind"] for record in originals)
        for row, origin in zip(rows, origins, strict=True):
            kind = origin["source_kind"]
            assert kind in {"constructed", "pack-train", "pack-validation", "packlic-train"}
            assert origin["vector_id"].startswith(f"{kind}:")
            if kind == "constructed":
                assert origin["source_file"] == "constructed by build_vectors.py"
                assert "split" not in origin
            else:
                assert origin["source_file"].startswith("20261030-oracle-pack-v10/")
                assert origin["split"] == ("validation" if kind == "pack-validation" else "train")
            assert origin["section"] == section
            assert type(origin["section_row"]) is int and origin["section_row"] >= 0
            assert origin["policy"].startswith("MS.SECURITYSUITE.")
            assert origin["rule_cell"] and origin["rule_reason_code"]
            content = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            assert sha256(content).hexdigest() == origin["row_sha256"]
            counts[kind] += 1
    assert counts == meta["after_by_source_kind"]
    assert sum(counts.values()) == 30
    assert before_counts == meta["before"]["by_source_kind"]
    assert sum(len(rows) for variants in cases.values() for rows in variants.values()) == 78


@pytest.fixture
def bundle(tmp_path, cases):
    write(tmp_path, "run-manifest.json", {"run_id": "synthetic-defender", "platform": "m365"})
    payload = {name: _operation_envelope(rows["good"]) for name, rows in cases.items()}
    write(tmp_path, "raw/exchange_policy.json", payload)
    return tmp_path


def test_bundle_writes_the_ordered_operations_once_and_preserves_overrides(cases, monkeypatch, request):
    writes = []
    write_fixture = write

    def record_write(root, path, payload):
        writes.append(path)
        write_fixture(root, path, payload)

    monkeypatch.setitem(globals(), "write", record_write)
    bundle = request.getfixturevalue("bundle")
    path = bundle / "raw/exchange_policy.json"
    expected = {name: {"value": rows["good"], "status": "ok"} for name, rows in cases.items()}
    assert writes == ["run-manifest.json", "raw/exchange_policy.json"]
    assert path.read_bytes() == (json.dumps(expected) + "\n").encode("utf-8")

    name = "antiPhishPolicies"
    operation(bundle, name, [], status="error", error="Synthetic failure", item_count=0)
    expected[name] = {"value": [], "status": "error", "error": "Synthetic failure", "item_count": 0}
    assert path.read_bytes() == (json.dumps(expected) + "\n").encode("utf-8")


def test_registration_and_exact_collector_field_contract(cases):
    module = importlib.import_module("auditex.scuba_adapters_defender")
    assert "defender_license" in module.ADAPTERS
    assert SECTION_KEYS == CONTRACT
    assert IPPS_SECTION_KEYS == IPPS_CONTRACT
    assert set(ADAPTERS) == set(CONTRACT) | set(IPPS_CONTRACT) | {"defender_license", "defender_dlp_license"}
    assert len(ADAPTERS) == 21
    assert not set(ADAPTERS) & PACK_SHAPE_DIGESTS.keys()
    assert "accepted_domains" not in ADAPTERS
    assert len({name for name, _ in CONTRACT.values()}) == 16
    assert set(cases) == {name for name, _ in CONTRACT.values()}
    for name, keys in CONTRACT.values():
        assert set(cases[name]) == {"good", "empty", "absent_exceptif", "enum_as_int", "error_row"}
        assert cases[name]["good"]
        assert all(set(row) <= set(keys) for row in cases[name]["good"])


@pytest.mark.parametrize("section", LIST_SECTIONS)
def test_round_trip_preserves_rule_rows_and_withholds_model_view(bundle, cases, section):
    name, keys = CONTRACT[section]
    rows = cases[name]["good"]
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == rule_rows(section, [{key: row[key] for key in keys if key in row} for row in rows])
    assert p[section] == NOT_COLLECTED
    assert p.report["sections"][section]["reason"] == "incomplete_shape"


@pytest.mark.parametrize("section", RULE_SECTIONS)
def test_absent_keys_stay_absent_and_null_stays_null(bundle, cases, section):
    name, keys = CONTRACT[section]
    absent = deepcopy(cases[name]["absent_exceptif"])
    assert "ExceptIfSentTo" not in absent[0]
    operation(bundle, name, absent)
    assert project_run(bundle, redact=False).rule_sections[section] == rule_rows(section, absent)
    null_row = {key: None for key in keys}
    operation(bundle, name, [null_row])
    assert project_run(bundle, redact=False).rule_sections[section] == rule_rows(section, [null_row])


@pytest.mark.parametrize("section", LIST_SECTIONS)
def test_values_are_not_defaulted_coerced_trimmed_sorted_or_filtered(bundle, section):
    name, keys = CONTRACT[section]
    values = [None, False, 1, " Disabled ", ["z", "a", "z", None], {"nested": [3, 1]}]
    rows = [{key: deepcopy(values[index % len(values)]) for index, key in enumerate(keys)}, {}]
    operation(bundle, name, rows)
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == rule_rows(section, rows)
    assert canonical(p.rule_sections[section]) == canonical(rule_rows(section, rows))  # Includes JSON boolean versus number types.


@pytest.mark.parametrize("section", [s for s in LIST_SECTIONS if "State" in CONTRACT[s][1]])
def test_integer_enum_reaches_rules_unchanged(bundle, cases, section):
    name, _ = CONTRACT[section]
    rows = cases[name]["enum_as_int"]
    operation(bundle, name, rows)
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == rows
    assert type(p.rule_sections[section][0]["State"]) is int
    assert p[section] == NOT_COLLECTED


def test_explicit_empty_operations_are_decisive(bundle):
    for name, _ in CONTRACT.values():
        operation(bundle, name, [], item_count=0)
    p = project_run(bundle)
    for section in LIST_SECTIONS:
        assert p.rule_sections[section] == []
        assert p[section] == NOT_COLLECTED
    assert p.rule_sections["defender_license"] is True


@pytest.mark.parametrize("section", LIST_SECTIONS)
def test_failed_coverage_never_makes_an_empty_answer(bundle, section):
    name, _ = CONTRACT[section]
    operation(bundle, name, [], item_count=0)
    write(bundle, "coverage.json", [{"collector": "exchange_policy", "name": name, "status": "failed"}])
    p = project_run(bundle)
    assert p.rule_sections[section] == NOT_COLLECTED
    if section in ATP_SECTIONS:
        assert p.rule_sections["defender_license"] == NOT_COLLECTED
    other = "conn_filter" if section == "admin_audit_log_config" else "admin_audit_log_config"
    assert p.rule_sections[other] != NOT_COLLECTED
    assert f"exchange_policy.{name}" in p.report["sections"][other]["ignored_failures"]


@pytest.mark.parametrize("marker", [
    {"error": "Synthetic failure"},
    {"read_state": "blocked"},
    {"collection_status": "not_collected"},
])
def test_failed_row_with_stale_fields_withholds_its_section_only(bundle, cases, marker):
    name = "safeLinksRules"
    operation(bundle, name, [{**cases[name]["good"][0], **marker}])
    p = project_run(bundle)
    assert p.rule_sections["safe_links_rules"] == NOT_COLLECTED
    assert p.rule_sections["admin_audit_log_config"] == cases["adminAuditLogConfig"]["good"]


@pytest.mark.parametrize("section", LIST_SECTIONS)
def test_error_rows_and_non_objects_are_unavailable(bundle, cases, section):
    name, _ = CONTRACT[section]
    for rows in (cases[name]["error_row"], [None]):
        operation(bundle, name, rows)
        p = project_run(bundle)
        assert p.rule_sections[section] == NOT_COLLECTED
        other = "conn_filter" if section == "admin_audit_log_config" else "admin_audit_log_config"
        assert p.rule_sections[other] != NOT_COLLECTED


def test_missing_operation_is_a_gap(bundle):
    write(bundle, "raw/exchange_policy.json", {})
    p = project_run(bundle)
    for section in ADAPTERS:
        assert p.rule_sections[section] == NOT_COLLECTED
        assert p.report["sections"][section]["reason"] == "missing_artifact"


def test_healthy_atp_reads_mean_licence_true(bundle):
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] is True
    assert p["defender_license"] == NOT_COLLECTED


def test_missing_collector_cannot_establish_a_licence(bundle):
    (bundle / "raw/exchange_policy.json").unlink()
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] == NOT_COLLECTED
    assert p.report["sections"]["defender_license"]["reason"] == "missing_artifact"


@pytest.mark.parametrize("section", ATP_SECTIONS)
def test_explicit_empty_licence_refusal_means_false(bundle, cases, section):
    name, _ = CONTRACT[section]
    operation(bundle, name, [], status="error", error="Synthetic licence refusal",
              error_class="license_required", item_count=0)
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] is False
    assert p.rule_sections[section] == NOT_COLLECTED
    other = next(s for s in ATP_SECTIONS if s != section)
    assert p.rule_sections[other] == cases[CONTRACT[other][0]]["good"]
    assert f"exchange_policy.{name}" in p.report["sections"]["defender_license"]["ignored_failures"]


@pytest.mark.parametrize("section", ATP_SECTIONS)
@pytest.mark.parametrize("error_class", ["command_error", "command_not_authenticated"])
def test_real_atp_failure_never_means_licence_false(bundle, section, error_class):
    name, _ = CONTRACT[section]
    operation(bundle, name, [], status="error", error="Synthetic failure", error_class=error_class, item_count=0)
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] == NOT_COLLECTED
    assert p.report["sections"]["defender_license"]["reason"] == "collector_error"


@pytest.mark.parametrize("inferred_sections", [ATP_SECTIONS, ATP_SECTIONS[:1], ATP_SECTIONS[1:]])
def test_inferred_atp_licence_refusal_withholds_like_plain_failure(bundle, inferred_sections):
    for section in ATP_SECTIONS:
        name, _ = CONTRACT[section]
        operation(bundle, name, [], status="failed", error_class="command_error")
    plain_failure = project_run(bundle)

    for section in ATP_SECTIONS:
        name, _ = CONTRACT[section]
        metadata = {"licence_inferred": True} if section in inferred_sections else {}
        operation(bundle, name, [], status="failed", error_class="license_required", **metadata)
    inferred_refusal = project_run(bundle)

    for section in (*ATP_SECTIONS, "defender_license"):
        assert plain_failure.rule_sections[section] == NOT_COLLECTED
        assert inferred_refusal.rule_sections[section] == NOT_COLLECTED
        assert inferred_refusal[section] == NOT_COLLECTED
        assert plain_failure.report["sections"][section]["reason"] == "collector_error"
        assert inferred_refusal.report["sections"][section]["reason"] == "collector_error"


@pytest.mark.parametrize("section", ATP_SECTIONS)
def test_missing_atp_operation_never_means_licence_true_or_false(bundle, section):
    path = bundle / "raw/exchange_policy.json"
    payload = json.loads(path.read_text())
    del payload[CONTRACT[section][0]]
    write(bundle, "raw/exchange_policy.json", payload)
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] == NOT_COLLECTED
    assert p.report["sections"]["defender_license"]["reason"] == "missing_artifact"


@pytest.mark.parametrize("metadata", [
    {"value": [{"Identity": "example.invalid"}], "item_count": 1},
    {"item_count": 1},
    {"chunk_files": ["raw/exchange_policy/atpPolicyForO365/part.jsonl"]},
])
def test_licence_refusal_with_rows_counts_or_chunks_is_not_a_false_flag(bundle, metadata):
    rows = metadata.get("value", [])
    operation(bundle, "atpPolicyForO365", rows, error="Synthetic refusal", error_class="license_required",
              **{key: value for key, value in metadata.items() if key != "value"})
    assert project_run(bundle).rule_sections["defender_license"] == NOT_COLLECTED


def test_licence_refusal_does_not_hide_a_real_failure_of_the_other_read(bundle):
    operation(bundle, "atpPolicyForO365", [], error="Synthetic refusal", error_class="license_required", item_count=0)
    operation(bundle, "atpProtectionPolicyRules", [], error="Synthetic failure", error_class="command_error")
    assert project_run(bundle).rule_sections["defender_license"] == NOT_COLLECTED


def test_unrelated_operation_failure_does_not_withhold_licence(bundle):
    operation(bundle, "safeLinksRules", [], error="Synthetic failure", error_class="command_error")
    p = project_run(bundle)
    assert p.rule_sections["defender_license"] is True
    assert "exchange_policy.safeLinksRules" in p.report["sections"]["defender_license"]["ignored_failures"]


@pytest.mark.parametrize("redact", [False, True])
def test_rule_addresses_never_reach_model_report_or_new_files(bundle, cases, redact):
    leak = "leak@example.invalid"
    row = {**cases["atpProtectionPolicyRules"]["good"][0], "Identity": leak,
           "SentTo": ["recipient"], "FreeField": leak, "TargetedUsersToProtect": [leak]}
    operation(bundle, "atpProtectionPolicyRules", [row])
    before = {p.relative_to(bundle): p.read_bytes() for p in bundle.rglob("*") if p.is_file()}
    p = project_run(bundle, redact=redact)
    assert p.rule_sections["atp_policy_rules"][0]["Identity"] == leak
    assert "FreeField" not in p.rule_sections["atp_policy_rules"][0]
    assert "TargetedUsersToProtect" not in p.rule_sections["atp_policy_rules"][0]
    assert leak not in canonical(p)
    assert leak not in json.dumps(p.report)
    assert "recipient" not in canonical(p)
    assert "recipient" not in json.dumps(p.report)
    assert {p.relative_to(bundle): p.read_bytes() for p in bundle.rglob("*") if p.is_file()} == before


def test_adapter_copies_nested_values_and_drops_unselected_fields(tmp_path, monkeypatch):
    rows = [{"Identity": "example.invalid", "FileTypes": ["exe", "cmd"],
             "source_name": "malwareFilterPolicy", "key": "example.invalid", "kind": "policy",
             "FreeField": "leak@example.invalid"}]
    bundle = Bundle(tmp_path, 100, 10000, 10)
    monkeypatch.setattr(bundle, "operation", lambda collector, name: rows)
    projected = ADAPTERS["anti_malware_policies"](bundle)
    projected[0]["FileTypes"].append("vbe")
    assert rows[0]["FileTypes"] == ["exe", "cmd"]
    assert set(projected[0]) == {"Identity", "FileTypes"}
    assert bundle.ignored_fields == {"FreeField"}


def test_anti_phish_adapter_keeps_settings_binds_the_summary_and_never_the_target_list(tmp_path, monkeypatch):
    from auditex.scuba_projection import PrivateSnapshot
    from azure_tenant_audit.value_rules.defender_targeted_users import (
        COVERAGE_KEY,
        SensitiveUsersBinding,
    )

    leak = "target-leak@example.invalid"
    digest = "ab" * 32
    known = {"version": 1, "state": "known", "input_hmac_sha256": digest, "input_count": 2,
             "protected_nonempty": True, "missing_count": 0}
    rows = [{"Identity": "Default", "IsDefault": True, "EnableTargetedDomainsProtection": True,
             "TargetedDomainsToProtect": ["partner.invalid"], "TargetedUsersToProtect": [leak],
             COVERAGE_KEY: {"version": 1, "state": "unusable", "echo": leak}},
            {"Identity": "Second", "IsDefault": False, COVERAGE_KEY: known}]
    bundle = Bundle(tmp_path, 100, 10000, 10)
    monkeypatch.setattr(bundle, "operation", lambda collector, name: rows)
    projected = ADAPTERS["anti_phish_policies"](bundle)
    # SS 2.2-2.4 keep their settings; SS 2.1 gets a minimal unusable proof, never the offending value.
    assert projected[0] == {"Identity": "Default", "IsDefault": True, "EnableTargetedDomainsProtection": True,
                            "TargetedDomainsToProtect": ["partner.invalid"], COVERAGE_KEY: {"version": 1, "state": "unusable"}}
    assert projected[1][COVERAGE_KEY] == {"version": 1, "state": "unusable"}      # nothing verified: unbound
    assert leak not in repr(projected)
    assert bundle.ignored_fields == {"TargetedUsersToProtect"}
    projected[0]["TargetedDomainsToProtect"].append("x")
    assert rows[0]["TargetedDomainsToProtect"] == ["partner.invalid"]
    bundle.sensitive_users = PrivateSnapshot(("a@example.invalid", "b@example.invalid"), SensitiveUsersBinding(2, digest), None)
    bundle.reset()
    bound = ADAPTERS["anti_phish_policies"](bundle)[1][COVERAGE_KEY]
    assert bound == known and bound is not known
    bundle.sensitive_users = PrivateSnapshot(("a@example.invalid", "b@example.invalid"), SensitiveUsersBinding(2, "cd" * 32), None)
    assert ADAPTERS["anti_phish_policies"](bundle)[1][COVERAGE_KEY] == {"version": 1, "state": "unusable"}


# Security & Compliance sections (SS 3.1-3.4 and 4.1) --------------------------------------------------------------------

REQUIRED_ALERTS = (
    "Suspicious email sending patterns detected", "Suspicious connector activity", "Suspicious Email Forwarding Activity",
    "Messages have been delayed", "Tenant restricted from sending unprovisioned email",
    "Tenant restricted from sending email", "A potentially malicious URL click was detected",
)
DLP_POLICY = {
    "Name": "P1", "Enabled": True, "Mode": "Enable",
    "Workload": "Exchange, SharePoint, OneDriveForBusiness, Teams, EndpointDevices",
    **dict.fromkeys(DLP_LIMITS, 0),
    **{key: ["All"] for key in ("ExchangeLocation", "SharePointLocation", "OneDriveLocation", "TeamsLocation",
                                "EndpointDlpLocation")},
}
DLP_RULE = {
    "Name": "R1", "ParentPolicyName": "P1", "Disabled": False, "IsAdvancedRule": False, "AdvancedRule": None,
    "ContentContainsSensitiveInformation": [{"name": name} for name in (
        "U.S. Social Security Number (SSN)", "U.S. Individual Taxpayer Identification Number (ITIN)", "Credit Card Number")],
    "BlockAccess": True, "BlockAccessScope": "All", "NotifyUser": ["recipient"], "NotifyUserType": "NotSet",
}
IPPS_POLICIES = ("MS.SECURITYSUITE.3.1v1", "MS.SECURITYSUITE.3.2v1", "MS.SECURITYSUITE.3.3v1",
                 "MS.SECURITYSUITE.3.4v1", "MS.SECURITYSUITE.4.1v1")
IPPS_SECTIONS = ("protection_alerts", "dlp_compliance_policies", "dlp_compliance_rules", "defender_dlp_license")
DLP_READS_OPS = ("dlpCompliancePolicies", "dlpComplianceRules")


@pytest.fixture
def ipps_bundle(tmp_path):
    write(tmp_path, "run-manifest.json", {"run_id": "synthetic-compliance", "platform": "m365"})
    operation(tmp_path, "protectionAlerts", [
        {"Name": name, "Disabled": False, "Severity": "Low", "Category": "ThreatManagement", "IsSystemRule": True}
        for name in REQUIRED_ALERTS])
    operation(tmp_path, "dlpLicense", [{"Count": 1}])
    operation(tmp_path, "dlpCompliancePolicies", [DLP_POLICY])
    operation(tmp_path, "dlpComplianceRules", [DLP_RULE])
    return tmp_path


def verdicts(root):
    from auditex.scuba_projection import rule_policy_section
    from azure_tenant_audit.value_rules import assess

    p = project_run(root, redact=False)
    out = {}
    for policy in IPPS_POLICIES:
        record = assess(policy, {s: rule_policy_section(p, policy, s) for s in (*IPPS_SECTIONS, "scuba_config")})
        out[policy] = (record["verdict"], record["reason_code"])
    return p, out


def ipps_skip(root, names, reason="ipps_session_not_opened", error_class="ipps_session_not_opened"):
    path = root / "raw/exchange_policy.json"
    payload = json.loads(path.read_text())
    for name in names:
        payload[name] = {"command": "constructed", "value": [], "status": "skipped", "reason": reason,
                         "error_class": error_class, "error": "constructed skip",
                         **({"item_count": 0} if error_class == "license_required" else {})}
    write(root, "raw/exchange_policy.json", payload)


def test_compliance_reads_decide_the_five_rows_and_stay_out_of_the_model_view(ipps_bundle):
    p, out = verdicts(ipps_bundle)
    assert out == {
        "MS.SECURITYSUITE.3.1v1": ("met", "all_types_protected"),
        "MS.SECURITYSUITE.3.2v1": ("met", "all_locations_covered"),
        "MS.SECURITYSUITE.3.3v1": ("met", "all_full_protection_rules_block"),
        "MS.SECURITYSUITE.3.4v1": ("met", "all_full_protection_rules_notify"),
        "MS.SECURITYSUITE.4.1v1": ("met", "required_alerts_enabled"),
    }
    assert p.rule_sections["protection_alerts"] == [{"Name": name, "Disabled": False} for name in REQUIRED_ALERTS]
    assert p.report["sections"]["protection_alerts"]["ignored_fields"] == ["Category", "IsSystemRule", "Severity"]
    assert p.rule_sections["dlp_compliance_policies"] == [DLP_POLICY]
    assert p.rule_sections["dlp_compliance_rules"] == [DLP_RULE]
    assert p.rule_sections["defender_dlp_license"] is True
    for section in IPPS_SECTIONS:
        assert p[section] == NOT_COLLECTED


def test_a_disabled_required_alert_is_not_met(ipps_bundle):
    alerts = [{"Name": name, "Disabled": name == "Messages have been delayed"} for name in REQUIRED_ALERTS]
    operation(ipps_bundle, "protectionAlerts", alerts)
    assert verdicts(ipps_bundle)[1]["MS.SECURITYSUITE.4.1v1"] == ("not_met", "required_alert_absent_or_disabled")


def test_no_session_withholds_every_compliance_section_with_its_reason(ipps_bundle):
    ipps_skip(ipps_bundle, ("protectionAlerts", "dlpLicense", "dlpCompliancePolicies", "dlpComplianceRules"))
    p, out = verdicts(ipps_bundle)
    assert set(out.values()) == {("not_assessed", "required_evidence_section_not_collected")}
    for section in IPPS_SECTIONS:
        assert p.rule_sections[section] == NOT_COLLECTED
        assert p.report["sections"][section]["detail"] == {"error_class": "ipps_session_not_opened",
                                                           "operation": "exchange_policy." + {
                                                               "protection_alerts": "protectionAlerts",
                                                               "dlp_compliance_policies": "dlpCompliancePolicies",
                                                               "dlp_compliance_rules": "dlpComplianceRules",
                                                               "defender_dlp_license": "dlpLicense"}[section]}


def test_no_dlp_cmdlet_reads_as_licence_not_detected(ipps_bundle):
    operation(ipps_bundle, "dlpLicense", [{"Count": 0}])
    ipps_skip(ipps_bundle, DLP_READS_OPS, "dlp_licence_not_detected", "license_required")
    p, out = verdicts(ipps_bundle)
    assert p.rule_sections["defender_dlp_license"] is False
    assert p.rule_sections["dlp_compliance_policies"] == p.rule_sections["dlp_compliance_rules"] == []
    for policy in IPPS_POLICIES[:4]:
        assert out[policy] == ("not_assessed", "data_unavailable_no_licence")
    assert out["MS.SECURITYSUITE.4.1v1"] == ("met", "required_alerts_enabled")
    assert "exchange_policy.dlpCompliancePolicies" in p.report["sections"]["dlp_compliance_policies"]["ignored_failures"]


def test_a_licence_skip_never_reads_empty_when_the_licence_fact_is_true_or_unreadable(ipps_bundle):
    ipps_skip(ipps_bundle, DLP_READS_OPS, "dlp_licence_not_detected", "license_required")
    p = project_run(ipps_bundle, redact=False)
    assert p.rule_sections["dlp_compliance_policies"] == p.rule_sections["dlp_compliance_rules"] == NOT_COLLECTED
    operation(ipps_bundle, "dlpLicense", [{"Count": 0}])
    write(ipps_bundle, "coverage.json", [{"collector": "exchange_policy", "name": "dlpLicense", "status": "failed"}])
    p = project_run(ipps_bundle, redact=False)
    assert p.rule_sections["defender_dlp_license"] == NOT_COLLECTED
    assert p.rule_sections["dlp_compliance_policies"] == NOT_COLLECTED


@pytest.mark.parametrize("rows", [
    [{"Count": "1"}], [{"Count": -1}], [{"Count": True}], [{}], [{"Count": 1}, {"Count": 1}],
])
def test_an_unreadable_licence_count_is_withheld(ipps_bundle, rows):
    operation(ipps_bundle, "dlpLicense", rows)
    p = project_run(ipps_bundle, redact=False)
    assert p.rule_sections["defender_dlp_license"] == NOT_COLLECTED
    assert p.report["sections"]["defender_dlp_license"]["reason"] == "incomplete_shape"


@pytest.mark.parametrize("enable, answer", [
    (True, ("met", "custom_covers_compliant")), (False, ("not_met", "custom_noncompliant")),
    (None, ("not_assessed", "policy_leaf_unusable")), ("absent", ("not_assessed", "policy_leaf_unusable"))])
def test_a_safe_attachments_policy_that_is_not_shown_to_be_on_never_passes(tmp_path, enable, answer):
    from azure_tenant_audit.value_rules import assess
    write(tmp_path, "run-manifest.json", {"run_id": "synthetic-defender", "platform": "m365"})
    policy = {"Identity": "All staff", "Enable": enable, "Action": "Block"}
    if enable == "absent":
        del policy["Enable"]
    scope = dict.fromkeys(SCOPE)
    for name, rows in {
        "safeAttachmentPolicies": [policy], "atpProtectionPolicyRules": [], "atpPolicyForO365": [],
        "safeAttachmentRules": [{"Identity": "All staff", "State": "Enabled", "Priority": 0, "SafeAttachmentPolicy": "All staff",
                                 **scope, "RecipientDomainIs": ["contoso.example"]}],
        "atpBuiltInProtectionRules": [{"Identity": "ATP Built-In Protection Rule", **{key: None for key in SCOPE if key.startswith("Except")}}],
        "acceptedDomains": [{"Name": "contoso.example", "DomainName": "contoso.example"}],
    }.items():
        operation(tmp_path, name, rows, item_count=len(rows))
    record = assess("MS.SECURITYSUITE.1.3v1", project_run(tmp_path).rule_sections)
    assert (record["verdict"], record["cell"]) == answer
    assert ("Enable of" in record["reason_text"]) is (answer[0] == "not_assessed")


@pytest.mark.parametrize("limits, verdict", [
    ({}, "met"), ({"SharePointLocationLimitCount": 2}, "not_assessed"), ({"ExchangeLocationLimitCount": None}, "not_assessed"),
    (None, "not_assessed"),
    # A location the policy leaves out altogether is still a finding.
    ({"SharePointLocationLimitCount": 2, "TeamsLocation": []}, "not_met")])
def test_a_dlp_location_covered_only_in_part_is_not_a_pass(ipps_bundle, limits, verdict):
    policy = {key: value for key, value in DLP_POLICY.items() if limits is not None or key not in DLP_LIMITS}
    operation(ipps_bundle, "dlpCompliancePolicies", [{**policy, **(limits or {})}])
    assert verdicts(ipps_bundle)[1]["MS.SECURITYSUITE.3.2v1"][0] == verdict


@pytest.mark.parametrize("section", ["safe_links_rules", "protection_policy_rules"])
@pytest.mark.parametrize("state", [None, "enabled", 1])
def test_a_safe_links_or_preset_rule_with_an_unreadable_state_is_not_switched_off(section, state):
    from test_review_value_rules_defender_dns import (
        BI_ALL,
        SCOPE_ALL,
        SL_BUILTIN,
        SL_FLAGS,
        _safelinks,
        _sl_rule,
    )

    from azure_tenant_audit.value_rules import assess
    preset = {"Identity": "Standard Preset Security Policy1", "State": "Enabled", **SCOPE_ALL}
    sections = _safelinks([{**_sl_rule("off", SCOPE_ALL, priority=0), "State": state}],
                          [SL_BUILTIN, {"Identity": "off", **{flag: False for flag in SL_FLAGS}}], BI_ALL)
    if section == "protection_policy_rules":
        sections = {**_safelinks([], [SL_BUILTIN], BI_ALL), "protection_policy_rules": [{**preset, "State": state}], "atp_policy_rules": [preset]}
    for number in (1, 2, 3):
        assert assess(f"MS.SECURITYSUITE.7.{number}v1", sections)["verdict"] == "not_assessed"
