"""M18-T03a: wrong-shaped JSON found by the fuzz harnesses never raises and never reads as clean.

Each case is the minimised crashing shape as a literal fixture (no fuzz dependency). A record that cannot be read is
skipped or read as unknown for the unit it affects; none confirms met or not_met on data it could not read.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from auditex.google_workspace.normalize import build_google_normalized_snapshot
from auditex.google_workspace.run import run_google_offline
from azure_tenant_audit import break_glass
from azure_tenant_audit.effective_admins import _user_view
from azure_tenant_audit.normalize import build_normalized_snapshot

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"


def _google(payloads: dict[str, Any]) -> dict[str, Any]:
    return build_google_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads, as_of=AS_OF)


def _azure(identity: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return build_normalized_snapshot(
        tenant_name="acme", run_id="run-1", collector_payloads={"identity": identity, **extra},
    )


# ---- Google: Reports activity with an events value that is not a list (google normalize.py event_names) -------


def test_google_activity_with_a_non_list_events_value_is_skipped_and_recorded(tmp_path: Path) -> None:
    payloads = {
        "google_reports": {
            "loginActivities": {
                "value": [
                    {"id": {"uniqueQualifier": "1"}, "events": 7.5},
                    {"id": {"uniqueQualifier": "2"}, "events": {"name": "suspicious_login"}},
                    {"id": {"uniqueQualifier": "3"}, "events": "suspicious_login"},
                    {"id": {"uniqueQualifier": "4"}, "events": [{"name": "login_success"}, 3, None]},
                ]
            }
        }
    }

    snapshot = _google(payloads)

    records = snapshot["google_activity_events"]["records"]
    assert [record["id"] for record in records] == ["4"]
    assert records[0]["event_names"] == ["login_success"]
    assert records[0]["events"] == [{"name": "login_success"}]

    # A replay records the activities and events that were left out: the log is incomplete, not clear.
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps(payloads), encoding="utf-8")
    code = run_google_offline(
        sample_path=sample, out=tmp_path, tenant_name="acme", run_name="r", domain=None, customer_id=None)
    coverage = json.loads((tmp_path / "acme-r" / "coverage.json").read_text(encoding="utf-8"))
    (row,) = [row for row in coverage if row["name"] == "loginActivities"]
    assert code == 1 and row["status"] != "ok" and row["error_class"] == "malformed_response"
    assert "5 activities or events" in row["error"]


def test_google_reports_that_are_not_a_mapping_read_as_no_activity() -> None:
    snapshot = _google({"google_reports": [{"events": []}]})

    assert "google_activity_events" not in snapshot


# ---- Google: a policy of an unrecognised setting in the 2-step list (normalize.py _two_step_records) ------------


def test_google_two_step_list_with_an_unrecognised_policy_gives_no_record_and_unknown_status() -> None:
    payloads = {"google_policies": {"twoStepVerificationPolicies": {"value": [{"setting": {"type": "unrecognised"}}]}}}

    snapshot = _google(payloads)

    assert "google_two_step_policies" not in snapshot
    assert snapshot["snapshot"]["two_step_policy_status"] == "unknown"


def test_google_two_step_list_with_a_policy_that_has_no_query_gives_no_record_and_unknown_status() -> None:
    payloads = {
        "google_policies": {
            "twoStepVerificationPolicies": {
                "value": [
                    {"setting": {"type": "unrecognised"}, "policyQuery": {"orgUnit": "orgUnits/root"}},
                    {"type": "ADMIN", "setting": {"type": "settings/security.two_step_verification_enforcement", "value": {}}},
                ]
            }
        }
    }

    snapshot = _google(payloads)

    assert "google_two_step_policies" not in snapshot
    assert snapshot["snapshot"]["two_step_policy_status"] == "unknown"


# ---- Azure: servicePrincipals with an appId that is not a string (normalize.py _build_conditional_access_graph) -


def test_azure_service_principal_with_a_non_string_app_id_is_not_indexed_by_app_id() -> None:
    identity = {
        "servicePrincipals": {
            "value": [
                {"id": "sp-1", "displayName": "Bad", "appId": {"id": "x"}},
                {"id": "sp-2", "displayName": "Worse", "appId": ["x"]},
                {"id": "sp-3", "displayName": "Good", "appId": "app-3"},
            ]
        }
    }
    conditional_access = {
        "conditionalAccessPolicies": {
            "value": [
                {
                    "id": "ca-1",
                    "displayName": "Apps",
                    "state": "enabled",
                    "conditions": {"applications": {"includeApplications": ["app-3", "app-missing"]}},
                    "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
                }
            ]
        }
    }

    snapshot = _azure(identity, conditional_access=conditional_access)

    relationships = {
        record["target_id"]: record
        for record in snapshot["relationships"]["records"]
        if record["kind"] == "relationship"
    }
    assert relationships["app-3"]["resolution"] == "resolved" and relationships["app-3"]["target_name"] == "Good"
    assert relationships["app-missing"]["resolution"] == "unresolved"


# ---- Azure: a referenced object whose displayName is not a string (normalize.py relationship dedupe) -----------


def test_azure_relationship_to_an_object_with_a_list_display_name_names_it_by_id() -> None:
    identity = {
        "users": {"value": [{"id": "user-1", "displayName": ["Alice"], "userPrincipalName": "alice@example.com"}]},
        "groups": {"value": [{"id": "group-1", "displayName": {"en": "Team"}}]},
    }
    conditional_access = {
        "conditionalAccessPolicies": {
            "value": [
                {
                    "id": "ca-1",
                    "displayName": "Users",
                    "state": "enabled",
                    "conditions": {"users": {"includeUsers": ["user-1"], "includeGroups": ["group-1"]}},
                    "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
                }
            ]
        }
    }

    snapshot = _azure(identity, conditional_access=conditional_access)

    relationships = {
        record["target_id"]: record
        for record in snapshot["relationships"]["records"]
        if record["kind"] == "relationship"
    }
    assert relationships["user-1"]["target_name"] == "user-1" and relationships["user-1"]["resolution"] == "resolved"
    assert relationships["group-1"]["target_name"] == "group-1" and relationships["group-1"]["resolution"] == "resolved"


# ---- Azure: a role definition with no id (break_glass.py resolve_accounts) -----------------------------------


def test_break_glass_role_definition_without_an_id_is_skipped_and_roles_read_as_unknown() -> None:
    kwargs: dict[str, Any] = {
        "users": [{"id": "u-bg1", "userPrincipalName": "bg1@example.com"}],
        "groups": [],
        "role_assignments": [{"principalId": "u-bg1", "roleDefinitionId": GLOBAL_ADMIN}],
        "role_definitions": [{"displayName": "Global Administrator"}, {"id": "role-x", "displayName": "Reader"}],
    }

    operator = break_glass.resolve_accounts(["bg1@example.com"], **kwargs)
    inferred = break_glass.resolve_accounts([], **kwargs)

    assert operator.state == "assessed" and operator.roles_unknown is True
    assert operator.global_admin_role_ids == set()
    assert inferred.roles_unknown is True and inferred.global_admin_role_ids == set()


def test_break_glass_role_definitions_that_all_have_ids_keep_roles_known() -> None:
    accounts = break_glass.resolve_accounts(
        ["bg1@example.com"],
        users=[{"id": "u-bg1", "userPrincipalName": "bg1@example.com"}],
        groups=[],
        role_assignments=[{"principalId": "u-bg1", "roleDefinitionId": GLOBAL_ADMIN}],
        role_definitions=[{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}],
    )

    assert accounts.roles_unknown is False
    assert accounts.global_admin_role_ids == {GLOBAL_ADMIN}


# ---- Azure: effective administrator whose enabled value is not hashable (effective_admins.py _user_view) -------


def test_user_view_reads_a_wrong_typed_enabled_value_as_unknown() -> None:
    assert _user_view([{"user_type": "Member", "enabled": [True]}]) == ("Member", None)
    assert _user_view([{"user_type": "Member", "enabled": {"value": True}}]) == ("Member", None)
    assert _user_view([{"user_type": "Member", "enabled": "false"}]) == ("Member", None)
    assert _user_view([{"user_type": "Member", "enabled": True}, {"user_type": "Member", "enabled": [True]}]) == ("Member", None)
    assert _user_view([{"user_type": "Member", "enabled": True}]) == ("Member", True)
    assert _user_view([{"user_type": "Guest", "enabled": False}]) == ("Guest", False)


def test_effective_admin_with_a_list_account_enabled_reads_enabled_as_unknown() -> None:
    identity = {
        "users": {"value": [{"id": "u-1", "displayName": "U1", "userPrincipalName": "u1@example.com", "accountEnabled": [True]}]},
        "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
        "roleAssignments": {"value": [{"id": "ra-1", "principalId": "u-1", "roleDefinitionId": GLOBAL_ADMIN}]},
    }

    snapshot = _azure(identity)

    (row,) = [r for r in snapshot["effective_admin_set"]["records"] if r["kind"] == "effective_admin"]
    assert row["principal_id"] == "u-1" and "enabled" not in row


# ---- Azure: DNS posture record whose record section is not an object (normalize.py _dns_presence, M18-T03c) ----


def _dns_record(snapshot: dict[str, Any]) -> dict[str, Any]:
    (record,) = snapshot["dns_posture_objects"]["records"]
    return record


def test_dns_posture_section_that_is_not_an_object_reads_the_domain_as_unreadable() -> None:
    from azure_tenant_audit.findings import build_findings

    for section, value in (("spf", [{"present": True}]), ("dmarc", 7), ("dkim", "selector1"), ("mta_sts", [True]),
                           ("bimi", [{"present": False}]), ("tls_rpt", ["v=TLSRPTv1"])):
        posture = {"domain": "contoso.com", "managed_by_microsoft": False, "spf": {"present": False}, section: value}
        snapshot = _azure({}, dns_posture={"domainPosture": {"value": [posture]}})

        record = _dns_record(snapshot)
        assert record["resolver_error"] == "unreadable_dns_evidence", section
        assert record.get("spf_present") is None and record.get("dmarc_present") is None
        assert record.get("bimi_present") is None and record.get("mta_sts_dns_present") is None
        # Nothing the domain published is known, so no record is called missing.
        assert not [item for item in build_findings([], normalized_snapshot=snapshot) if str(item.get("id", "")).startswith("dns_posture:")]


def test_dns_posture_mta_sts_policy_that_is_not_an_object_reads_the_domain_as_unreadable() -> None:
    posture = {"domain": "contoso.com", "spf": {"present": True}, "mta_sts": {"dns_present": True, "policy": "enforce"}}

    record = _dns_record(_azure({}, dns_posture={"domainPosture": {"value": [posture]}}))

    assert record["resolver_error"] == "unreadable_dns_evidence"
    assert record.get("mta_sts_policy_mode") is None


def test_dns_posture_with_object_or_absent_sections_keeps_its_reading() -> None:
    posture = {"domain": "contoso.com", "spf": {"present": True, "all_qualifier": "-"}, "dmarc": None,
               "mta_sts": {"dns_present": True, "policy": {"mode": "enforce"}}}

    record = _dns_record(_azure({}, dns_posture={"domainPosture": {"value": [posture]}}))

    assert record.get("resolver_error") is None
    assert record["spf_present"] is True and record["spf_all_qualifier"] == "-"
    assert record["mta_sts_policy_mode"] == "enforce"


# ---- Azure: assigned licence whose disabledPlans is not a list (effective_admins.py _licence_fields, M18-T03c) -----


def test_licence_with_a_non_list_disabled_plans_value_reads_as_unknown() -> None:
    from azure_tenant_audit.effective_admins import _licence_fields

    sku = {"skuId": "sku-1", "skuPartNumber": "O365_BUSINESS_PREMIUM",
           "servicePlans": [{"servicePlanId": "plan-1", "servicePlanName": "EXCHANGE_S_STANDARD"}]}
    skus = {"sku-1": [sku]}
    for disabled in (None, False, 9223372036854775808, "plan-1", {"plan-1": True}):
        licensed = {"u-1": {"assignedLicenses": [{"skuId": "sku-1", "disabledPlans": disabled}]}}

        fields = _licence_fields("u-1", skus=skus, licensed=licensed, evidence_reasons=[])

        assert fields == {"licence_state": "unknown", "licence_reason": "disabled_plans_unreadable"}, disabled

    readable = {"u-1": {"assignedLicenses": [{"skuId": "sku-1", "disabledPlans": []}]}}
    assert _licence_fields("u-1", skus=skus, licensed=readable, evidence_reasons=[]) == {
        "licence_state": "known", "mailbox_licence": True, "productivity_licence": False,
        "licence_sku_part_numbers": ["O365_BUSINESS_PREMIUM"],
    }
