"""M18-T03d: wrong-shaped evidence from the hostman fuzz campaign never raises and never reads as clean.

Each case is the minimised shape behind one offline_replay crash, as a literal fixture (no fuzz dependency). Evidence
that cannot be read is dropped or read as unknown for the unit it affects; none confirms a verdict on it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)


def _snapshot(**payloads: Any) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)


def _findings(**payloads: Any) -> list[dict[str, Any]]:
    return build_findings([], normalized_snapshot=_snapshot(**payloads), now=AS_OF)


# ---- app credentials: a credential or redirect list that is not a list (findings.py _earliest_state, redirects;
# ---- breach/credentials.py _credentials) ------------------------------------------------------------------------


def test_app_credential_lists_that_are_not_lists_read_as_empty() -> None:
    expired = {"key_id": "k1", "end_date_time": "2020-01-01T00:00:00Z"}
    payloads = {
        "app_credentials": {
            "applicationCredentials": {"value": [
                {"id": "app-1", "app_id": "a1", "password_credentials": 7.5, "key_credentials": 2.5,
                 "redirect_uris": 1.5, "federated_credentials": 3.5, "required_resource_access": 4.5},
                {"id": "app-2", "app_id": "a2", "password_credentials": [expired, 3, None]},
            ]},
            "servicePrincipalCredentials": {"value": [
                {"id": "sp-1", "app_id": "a1", "password_credentials": 7.5, "key_credentials": 2.5,
                 "reply_urls": 1.5, "tags": 6.5},
            ]},
        }
    }

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    apps = {row["id"]: row for row in snapshot["application_credential_objects"]["records"]}
    for key in ("password_credentials", "key_credentials", "redirect_uris", "required_resource_access"):
        assert apps["app-1"].get(key, []) == []  # empty lists are compacted away
    assert apps["app-1"]["federated_read_state"] == "unknown"  # unreadable, never "none configured"
    sps = snapshot["service_principal_credential_objects"]["records"]
    assert all(sps[0].get(key, []) == [] for key in ("password_credentials", "key_credentials", "reply_urls", "tags"))
    rules = {(row.get("rule_id"), row.get("affected_objects", [None])[0]) for row in findings}
    assert not any(name in {"app-1", "a1"} and str(rule).startswith("app_credentials.") for rule, name in rules)
    assert any(rule == "app_credentials.secret_expired" for rule, _ in rules)


# ---- attack graph: a principal name that is not a string (attack_graph.py tier0_principal_labels) ---------------

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"


def test_attack_graph_labels_a_principal_with_a_non_string_name_by_its_id() -> None:
    from azure_tenant_audit.attack_graph import analyze_attack_graph

    identity = {
        "users": {"value": [
            {"id": "u-1", "displayName": "Ann", "userPrincipalName": {"value": [{"id": "x"}]}, "accountEnabled": True},
            {"id": "u-2", "displayName": "Bob", "userPrincipalName": "bob@example.com", "accountEnabled": True},
        ]},
        "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
        "roleAssignments": {"value": [
            {"id": "ra-1", "principalId": "u-1", "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"},
            {"id": "ra-2", "principalId": "u-2", "roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/"},
        ]},
    }

    summary = analyze_attack_graph(_snapshot(identity=identity), now=AS_OF)["summary"]

    assert summary["tier0_principal_labels"] == ["bob@example.com", "u-1"]


# ---- breach audit window: a retention longer than the calendar (breach/_build.py covered_audit_interval) --------


def test_audit_retention_past_the_calendar_floors_at_the_window_start() -> None:
    from azure_tenant_audit.breach._build import covered_audit_interval

    window = {"window_start": "2026-11-01T00:00:00Z", "window_end": "2026-12-01T00:00:00Z"}
    start, end = datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC)

    for retention in (10**12, 10**6, 740_000):
        assert covered_audit_interval({**window, "retention_days": retention}) == (start, end)
    assert covered_audit_interval({**window, "retention_days": 7}) == (datetime(2026, 11, 24, tzinfo=UTC), end)


# ---- Google: a forwarding address listed twice (duplicate_finding_ids in the replayed bundle) --------------------


def _forwarding_fixture(*mailboxes: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    payloads = {
        "google_directory": {"domains": {"value": [{"domainName": "example.com", "isPrimary": True, "verified": True}]}},
        "google_gmail_settings": {"mailboxSettings": {"value": list(mailboxes)}},
    }
    snapshot = build_google_normalized_snapshot(
        tenant_name="example.com", run_id="run-1", collector_payloads=payloads, as_of=AS_OF,
    )

    return snapshot, build_google_findings(snapshot, now=AS_OF)


def test_google_findings_from_a_repeated_row_have_unique_ids() -> None:
    ready = {"forwardingEmail": "ready@other.test", "verificationStatus": "accepted"}
    mailbox = {"userEmail": "admin@example.com", "forwardingAddresses": [ready, dict(ready)]}
    _, findings = _forwarding_fixture(mailbox, dict(mailbox))

    ids = [row["id"] for row in findings]
    assert len(ids) == len(set(ids))
    [finding] = [row for row in findings if row["rule_id"] == "google.gmail_external_forwarding_address_ready"]
    assert finding["id"] == "google.gmail_external_forwarding_address_ready:admin@example.com:ready@other.test"
    [ref] = finding["evidence_refs"]
    assert ref["artifact_path"] == "normalized/google_mailbox_settings.json"
    assert ref["record_key"] == "google_mailbox_setting:admin@example.com"
    assert finding["returned_value"] == "ready@other.test"


def test_google_forwarding_findings_keep_distinct_rows_with_a_shared_identity() -> None:
    mailboxes = [
        {"userEmail": "admin@example.com", "forwardingAddresses": [{"forwardingEmail": "ready@other.test", "verificationStatus": status}]}
        for status in ("accepted", "verified")
    ]
    snapshot, findings = _forwarding_fixture(*mailboxes)
    ready = [row for row in findings if row["rule_id"] == "google.gmail_external_forwarding_address_ready"]
    assert len(ready) == len({row["id"] for row in ready}) == 2
    assert {row["returned_value"] for row in ready} == {"ready@other.test"}
    records = {row["key"]: row for row in snapshot["google_mailbox_settings"]["records"]}
    cited_statuses = []
    for finding in ready:
        [ref] = finding["evidence_refs"]
        assert ref["artifact_path"] == "normalized/google_mailbox_settings.json"
        [address] = records[ref["record_key"]]["forwarding_addresses"]
        cited_statuses.append(address["verificationStatus"])
    assert sorted(cited_statuses) == ["accepted", "verified"]


# ---- DNS posture: a DMARC policy that is an object (unsafe_contract_artifact in the replayed report pack) --------


def test_dmarc_policy_that_is_not_a_scalar_is_unreadable_and_not_copied_into_evidence() -> None:
    import json

    planted = {"applicationCredentials": {"value": [{"id": "app-1", "password_credentials": []}]}}
    payloads = {"dns_posture": {"domainPosture": {"value": [
        {"domain": "example.com", "spf": {"present": True, "all_qualifier": {"secret": 1}},
         "dmarc": {"present": True, "policy": planted, "subdomain_policy": ["reject"], "pct": 100}},
        {"domain": "example.org", "spf": {"present": True, "all_qualifier": "-all"},
         "dmarc": {"present": True, "policy": "none", "pct": 100}},
    ]}}}

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    records = {row["domain"]: row for row in snapshot["dns_posture_objects"]["records"]}
    assert records["example.com"].get("dmarc_policy") is None
    assert records["example.com"].get("dmarc_subdomain_policy") is None
    assert records["example.com"].get("spf_all_qualifier") is None
    assert records["example.org"]["dmarc_policy"] == "none"
    assert "applicationCredentials" not in json.dumps(findings)
    rules = {(row["rule_id"], row["affected_objects"][0]) for row in findings}
    assert ("dns_posture.dmarc_monitor_only", "example.org") in rules
    assert ("dns_posture.dmarc_monitor_only", "example.com") not in rules


# ---- M18-T03e (Isambard campaign seg0): app credential rows carrying keys the collector never writes -------------
# The multi-tenant and no-owner findings carry the whole application record as evidence, so an extra key inside a
# credential or redirect row (federated credentialId, a password secretText) reached the report pack and the bundle
# failed its own AI-safe check (validation:unsafe_contract_artifact). Rows keep only the collector's fields.


def _sensitive_keys(value: Any, path: str = "") -> list[str]:
    from azure_tenant_audit.contracts import ai_safe_key_is_sensitive

    hits: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}/{key}"
            if ai_safe_key_is_sensitive(str(key)):
                hits.append(here)
            hits.extend(_sensitive_keys(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            hits.extend(_sensitive_keys(item, f"{path}[{index}]"))
    return hits


def test_app_credential_rows_keep_only_collector_fields_in_finding_evidence() -> None:
    expired = {"key_id": "k2", "end_date_time": "2025-12-31T23:59:59Z", "secretText": "x", "credentialId": "c"}
    payloads = {
        "app_credentials": {
            "applicationCredentials": {"value": [
                {"id": "app-2", "app_id": "2", "display_name": "Legacy App", "owner_count": 0,
                 "sign_in_audience": "AzureADMultipleOrgs",
                 "federated_credentials": [{"credentialId": "cred-001", "name": "Test Federated"}, "loose"],
                 "password_credentials": [expired], "key_credentials": [dict(expired, key_id="k3")],
                 "redirect_uris": [{"scheme": "http", "uri": "http://app.example.com/cb", "clientSecret": "s"}]},
            ]},
            "servicePrincipalCredentials": {"value": [
                {"id": "sp-2", "app_id": "2", "password_credentials": [expired],
                 "reply_urls": [{"uri": "https://app.example.com/cb", "password": "p"}]},
            ]},
        }
    }

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    rule_ids = {finding["rule_id"] for finding in findings}
    assert {"app_credentials.multi_tenant_audience", "app_credentials.no_owner",
            "app_credentials.redirect_insecure"} <= rule_ids
    assert any(rule.startswith("app_credentials.") and "expired" in rule for rule in rule_ids)
    assert _sensitive_keys([finding.get("evidence") for finding in findings]) == []
    app = snapshot["application_credential_objects"]["records"][0]
    assert app["federated_credentials"] == [
        {"id": None, "name": "Test Federated", "issuer": None, "subject": None, "audiences": []}
    ]
    assert app["password_credentials"][0]["key_id"] == "k2"
    assert app["redirect_uris"][0]["uri"] == "http://app.example.com/cb"
    sp = snapshot["service_principal_credential_objects"]["records"][0]
    assert _sensitive_keys(sp) == []


# ---- M18-T03f (hostman campaign 2): mail-flow rows carrying an object where text or a recipient list belongs -----
# The transport-rule and inbox-rule findings carry the whole normalised record as evidence, so an object planted as a
# rule name or an internal recipient list reached the report pack with its keys and the bundle failed its own
# AI-safe check. Text fields keep text only; recipient lists keep their text entries only.

_PLANTED = {"applicationCredentials": {"value": [{"id": "app-1", "password_credentials": []}]},
            "servicePrincipalCredentials": {"value": []}}


def test_transport_rule_named_by_an_object_keeps_its_finding_without_the_object() -> None:
    import json

    payloads = {"exchange_policy": {
        "acceptedDomains": {"value": [{"Name": "contoso.com", "DomainName": "contoso.com"}]},
        "transportRules": {"value": [{"Name": _PLANTED, "Identity": ["rule"], "State": "Enabled", "Mode": "Enforce",
                                      "RedirectMessageTo": ["finance@evil.example"]}]},
    }}

    findings = _findings(**payloads)

    redirects = [row for row in findings if row["rule_id"] == "exchange.transport_external_redirect"]
    assert len(redirects) == 1
    assert _sensitive_keys([row.get("evidence") for row in findings]) == []
    assert "applicationCredentials" not in json.dumps(findings)


def test_inbox_rule_with_an_object_for_recipients_keeps_its_finding_without_the_object() -> None:
    import json

    payloads = {"mailbox_forwarding": {"messageRules": {"value": [
        {"rule_id": "rule-1", "user_id": "u1", "user_principal_name": "alice@contoso.com", "display_name": _PLANTED,
         "is_enabled": True, "forwards_externally": True, "forwards_internally": False,
         "external_recipients": ["attacker@evil.example", _PLANTED], "internal_recipients": _PLANTED,
         "hide_from_user": False, "delete_action": False},
    ]}}}

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    rule = snapshot["inbox_rule_objects"]["records"][0]
    assert rule["external_recipients"] == ["attacker@evil.example"]
    assert rule.get("internal_recipients") in (None, [])
    assert rule.get("display_name") is None
    assert any(row["rule_id"] == "mailbox_forwarding.external_inbox_rule" for row in findings)
    assert _sensitive_keys([row.get("evidence") for row in findings]) == []
    assert "applicationCredentials" not in json.dumps(findings)


# ---- M18-T03f-FIX (REV6 H1): a present but malformed forwarding target or enabled flag keeps its finding --------
# Dropping a non-scalar to None made a present forwarding target or an enabled flag read as clear. Malformed input
# keeps the finding; the evidence holds a placeholder or the first text entry, never the object's keys.

import pytest  # noqa: E402


@pytest.mark.parametrize("field", ["ForwardingAddress", "ForwardingSmtpAddress"])
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("smtp:x@evil.example", "smtp:x@evil.example"),
        ({"Name": "Ext Contact", **_PLANTED}, "<unreadable>"),
        (["smtp:x@evil.example", _PLANTED], "smtp:x@evil.example"),
        ([_PLANTED], "<unreadable>"),
    ],
)
def test_malformed_forwarding_target_keeps_the_forwarding_finding(field: str, value: Any, expected: str) -> None:
    import json

    payloads = {"exchange_policy": {"mailboxForwarding": {"value": [
        {"Identity": "alice", "PrimarySmtpAddress": "alice@contoso.com", field: value},
    ]}}}

    findings = _findings(**payloads)

    hits = [row for row in findings if row["rule_id"] == "exchange.mailbox_forwarding_configured"]
    assert len(hits) == 1
    key = "forwarding_address" if field == "ForwardingAddress" else "forwarding_smtp_address"
    assert hits[0]["evidence"][key] == expected
    assert _sensitive_keys([row.get("evidence") for row in findings]) == []
    assert "applicationCredentials" not in json.dumps(findings)


@pytest.mark.parametrize("field", ["ForwardingAddress", "ForwardingSmtpAddress"])
@pytest.mark.parametrize("value", [{}, [], None, ""])
def test_empty_forwarding_target_still_reads_as_no_forwarding(field: str, value: Any) -> None:
    payloads = {"exchange_policy": {"mailboxForwarding": {"value": [
        {"Identity": "alice", "PrimarySmtpAddress": "alice@contoso.com", field: value},
    ]}}}

    assert not [row for row in _findings(**payloads) if row["rule_id"] == "exchange.mailbox_forwarding_configured"]


@pytest.mark.parametrize("value", [{"on": True, **_PLANTED}, [True], ["yes", _PLANTED]])
def test_inbox_rule_with_a_malformed_enabled_flag_keeps_its_findings(value: Any) -> None:
    import json

    payloads = {"mailbox_forwarding": {"messageRules": {"value": [
        {"rule_id": "rule-1", "user_id": "u1", "user_principal_name": "alice@contoso.com", "is_enabled": value,
         "forwards_externally": True, "forwards_internally": False, "external_recipients": ["attacker@evil.example"],
         "hide_from_user": True, "delete_action": False},
    ]}}}

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    rules = {row["rule_id"] for row in findings}
    assert "mailbox_forwarding.external_inbox_rule" in rules
    assert "mailbox_forwarding.hide_from_user" in rules
    assert snapshot["inbox_rule_objects"]["records"][0]["is_enabled"] is True
    assert _sensitive_keys([row.get("evidence") for row in findings]) == []
    assert "applicationCredentials" not in json.dumps(findings)


@pytest.mark.parametrize("value", [{}, [], None, False])
def test_inbox_rule_with_an_empty_or_false_enabled_flag_stays_off(value: Any) -> None:
    payloads = {"mailbox_forwarding": {"messageRules": {"value": [
        {"rule_id": "rule-1", "user_id": "u1", "is_enabled": value, "forwards_externally": True,
         "external_recipients": ["attacker@evil.example"]},
    ]}}}

    assert not [row for row in _findings(**payloads) if row["rule_id"].startswith("mailbox_forwarding.")]
