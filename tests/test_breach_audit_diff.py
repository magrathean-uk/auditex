"""Recent application consent, federated credential, secret and certificate audit diffs."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from azure_tenant_audit import breach
from azure_tenant_audit.normalize import build_normalized_snapshot

NOW = datetime(2026, 11, 30, tzinfo=UTC)
APP_ID = "00000000-0000-0000-0000-000000000001"
APP_OBJECT = "00000000-0000-0000-0000-000000000002"
PRINCIPAL = "00000000-0000-0000-0000-000000000003"
CRED_1 = "00000000-0000-0000-0000-000000000004"
CRED_2 = "00000000-0000-0000-0000-000000000005"
ACTIVITIES = ("Consent to application", "Update application", "Update service principal")
CONSENT = "breach.consent_granted_recent"
FIC = "breach.federated_credential_added"
APP = "breach.app_credential_added"
SECRETS = "Update application \u2013 Certificates and secrets management "


def event(activity, target, props, *, time="2026-11-27T00:00:00Z", result="success"):  # noqa: ANN001, ANN202
    return {
        "id": "Directory_synthetic-event", "activityDateTime": time, "activityDisplayName": activity,
        "category": "ApplicationManagement", "result": result,
        "additionalDetails": [{"key": "AppId", "value": APP_ID}, {"key": "Note", "value": "raw private note"}],
        "initiatedBy": {"user": {"id": "raw user id", "displayName": "raw actor name"}},
        "targetResources": [{"id": target, "displayName": "raw app name", "modifiedProperties": props}],
    }


def grant(scope, *, previous="User.Read", principal=PRINCIPAL):  # noqa: ANN001, ANN202
    def entry(value):  # noqa: ANN001, ANN202
        return (
            f"[[Id: opaque-grant-id, ClientId: {principal}, PrincipalId: omit-this-id, ResourceId: omit-this-id, "
            f"ConsentType: Principal, Scope: {value}, CreatedDateTime: , LastModifiedDateTime ]]"
        )

    return {
        "displayName": "ConsentAction.Permissions",
        "oldValue": None,
        "newValue": json.dumps(f"{entry(previous)} => {entry(scope)}; "),
    }


def credential(credential_id, *, subject="raw private subject"):  # noqa: ANN001, ANN202
    return {
        "Id": credential_id, "Issuer": "https://oidc.example/private-path", "Subject": subject,
        "Name": "raw credential name", "Description": "raw credential description",
        "Audiences": ["raw audience"],
    }


def fic(old, new):  # noqa: ANN001, ANN202
    return {"displayName": "FederatedIdentityCredentials", "oldValue": json.dumps(old), "newValue": json.dumps(new)}


def keys(old, new):  # noqa: ANN001, ANN202
    def value(ids):  # noqa: ANN001, ANN202
        return json.dumps([f"[KeyIdentifier={ident},KeyType=AsymmetricX509Cert,KeyUsage=Verify,DisplayName=CN=raw, name]" for ident in ids])

    return {"displayName": "KeyDescription", "oldValue": value(old), "newValue": value(new)}


def audit_section(*rows, **changes):  # noqa: ANN002, ANN003, ANN202
    return {
        "value": list(rows), "window_start": "2026-10-31T00:00:00Z", "window_end": "2026-11-30T00:00:00Z",
        "covered_start": "2026-10-31T00:00:00Z", "retention_days": 30,
        "activities": [{"activity": name, "status": "ok"} for name in ACTIVITIES],
        **changes,
    }


def snapshot(*rows, **changes):  # noqa: ANN002, ANN003, ANN202
    return build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"security": {"breachAudits": audit_section(*rows, **changes)}}
    )


ALL_STREAMS = [{"activity": name, "status": "ok"} for name in breach.audit_activities("m365")]


def findings(snap, rule_id):  # noqa: ANN001, ANN202
    return [row for row in breach.run_rules(snap, now=NOW) if row["rule_id"] == rule_id]


@pytest.mark.parametrize(
    ("permission_names", "severity", "risky"),
    [
        ("Mail.Send User.Read", "high", ["Mail.Send"]),
        ("full_access_as_user", "high", ["full_access_as_user"]),
        ("EWS.AccessAsUser.All", "high", ["EWS.AccessAsUser.All"]),
        ("mail.readwrite", "high", ["mail.readwrite"]),
        ("User.Read profile", "medium", []),
    ],
)
def test_recent_consent_uses_granted_scopes(permission_names, severity, risky):  # noqa: ANN001
    snap = snapshot(event("Consent to application", PRINCIPAL, [grant(permission_names, previous="Directory.ReadWrite.All")]))
    hit, = findings(snap, CONSENT)
    assert hit["severity"] == severity
    assert hit["affected_objects"] == [PRINCIPAL]
    assert hit["returned_value"]["high_risk_scopes"] == risky
    assert hit["returned_value"]["app_id"] == APP_ID
    assert "raw actor name" not in json.dumps(hit)


@pytest.mark.parametrize("scope_order", [("Mail.Send", "User.Read"), ("User.Read", "Mail.Send")])
def test_recent_consent_rates_the_union_of_grants_per_event_and_principal(scope_order) -> None:
    row = event("Consent to application", PRINCIPAL, [grant(scope_order[0])])
    row["targetResources"].extend([
        {"id": PRINCIPAL, "modifiedProperties": [grant(scope_order[1])]},
        {"id": PRINCIPAL, "modifiedProperties": [grant("User.Read")]},
        {"id": APP_OBJECT, "modifiedProperties": [grant("profile", principal=APP_OBJECT)]},
    ])
    snap = snapshot(row)
    observed = findings(snap, CONSENT)
    assert len(observed) == 2
    by_principal = {item["returned_value"]["service_principal_id"]: item for item in observed}
    assert set(by_principal) == {PRINCIPAL, APP_OBJECT}
    high = by_principal[PRINCIPAL]
    assert high["id"] == f"breach:consent_granted_recent:{row['id']}:{PRINCIPAL}"
    assert high["severity"] == "high" and high["affected_objects"] == [PRINCIPAL]
    assert high["returned_value"] == {
        "state": "read", "service_principal_id": PRINCIPAL, "app_id": APP_ID,
        "permission_names": ["Mail.Send", "User.Read"], "high_risk_scopes": ["Mail.Send"],
    }
    other = by_principal[APP_OBJECT]
    assert other["severity"] == "medium" and other["returned_value"]["permission_names"] == ["profile"]
    assert high["evidence_refs"] == other["evidence_refs"]


@pytest.mark.parametrize(("types", "expected_type"), [
    (("X509CertAndPassword", "Password"), "X509CertAndPassword"),
    (("AsymmetricX509Cert", "X509CertAndPassword"), "unknown"),
    (("AsymmetricX509Cert", "X509CertAndPassword", "Password"), "unknown"),
])
@pytest.mark.parametrize("swapped", [False, True])
def test_a_repeated_key_id_reads_the_same_in_either_order(
    types: tuple[str, ...], expected_type: str, swapped: bool,
) -> None:
    # A SAML signing certificate and the password that protects it share one id; the public half has its own.
    entries = []
    for kind in types:
        usage = "Sign" if kind == "X509CertAndPassword" else "Verify"
        entries.append(f"[KeyIdentifier={CRED_1},KeyType={kind},KeyUsage={usage},DisplayName=x]")
    entries.append(f"[KeyIdentifier={CRED_2},KeyType=AsymmetricX509Cert,KeyUsage=Verify,DisplayName=x]")
    change = {"displayName": "KeyDescription", "oldValue": "[]", "newValue": json.dumps(entries[::-1] if swapped else entries)}
    snap = snapshot(event("Update service principal", PRINCIPAL, [change]))

    hits = [row["returned_value"] for row in findings(snap, "breach.app_credential_added")]
    assert sorted((hit["key_id"], hit["key_type"]) for hit in hits) == sorted([
        (CRED_1, expected_type), (CRED_2, "AsymmetricX509Cert"),
    ])


def test_a_password_with_an_id_of_its_own_is_still_a_password() -> None:
    entry = f"[KeyIdentifier={CRED_1},KeyType=Password,KeyUsage=Verify,DisplayName=x]"
    change = {"displayName": "KeyDescription", "oldValue": "[]", "newValue": json.dumps([entry, entry])}
    hit, = findings(snapshot(event("Update service principal", PRINCIPAL, [change])), "breach.app_credential_added")
    assert hit["returned_value"]["key_type"] == "Password"


@pytest.mark.parametrize(("activity", "target"), [("Update application", APP_OBJECT), ("Update service principal", PRINCIPAL)])
def test_fic_diff_compares_credential_ids(activity, target):  # noqa: ANN001
    old = [credential(CRED_1)]
    new = [credential(CRED_1, subject="edited subject"), credential(CRED_2)]
    hit, = findings(snapshot(event(activity, target, [fic(old, new)])), FIC)
    assert hit["severity"] == "medium"
    assert hit["affected_objects"] == [target]
    assert hit["returned_value"]["federated_identity_id"] == CRED_2
    assert hit["returned_value"]["issuer_host"] == "oidc.example"
    assert "raw private subject" not in json.dumps(hit)


def test_fic_on_privileged_service_principal_is_high() -> None:
    snap = snapshot(event("Update service principal", PRINCIPAL, [fic([], [credential(CRED_1)])]))
    snap["role_assignments"] = {"records": [{
        "principal_id": PRINCIPAL, "role_definition_id": "62e90394-69f5-4237-9190-012177145e10",
    }]}
    hit, = findings(snap, FIC)
    assert hit["severity"] == "high"
    assert hit["returned_value"]["privileged_roles"] == ["Global Administrator"]


def test_minimised_audit_rows_survive_raw_and_offline_replay() -> None:
    consent = event("Consent to application", PRINCIPAL, [grant("Mail.Send")])
    change = event("Update application", APP_OBJECT, [fic([], [credential(CRED_1)])])
    safe_consent = breach.sanitise_audit_row(consent)
    safe_change = breach.sanitise_audit_row(change)
    assert safe_consent["targetResources"] == [{
        "id": PRINCIPAL, "consent_grant": {
            "state": "read", "app_id": APP_ID, "service_principal_id": PRINCIPAL, "permission_names": ["Mail.Send"],
        },
    }]
    assert safe_change["targetResources"] == [{
        "id": APP_OBJECT, "federated_credential_diff": {
            "state": "read", "old_credential_ids": [],
            "new_credentials": [{"federated_identity_id": CRED_1, "issuer_host": "oidc.example"}],
        }, "key_credential_diff": {"state": "no_change"},
    }]
    safe_secret = breach.sanitise_audit_row(event(SECRETS, APP_OBJECT, [keys([CRED_1], [CRED_1, CRED_2])]))
    assert safe_secret["targetResources"] == [{
        "id": APP_OBJECT, "key_credential_diff": {
            "state": "read", "old_key_ids": [CRED_1],
            "new_keys": [{"key_id": CRED_1, "key_type": "AsymmetricX509Cert"}, {"key_id": CRED_2, "key_type": "AsymmetricX509Cert"}],
        },
    }]
    for row in (safe_consent, safe_change, safe_secret):
        assert set(row) == {"id", "activityDateTime", "activityDisplayName", "category", "result", "targetResources"}
        assert breach.sanitise_audit_row(row) == row
        assert not any(value in json.dumps(row) for value in ("private-path", "raw ", "omit-this-id"))


@pytest.mark.parametrize("bad", [None, "", "not JSON", "null", "{}", "[null]", '[{"Id":42}]'])
@pytest.mark.parametrize("side", ["oldValue", "newValue"])
def test_unreadable_fic_values_leave_a_gap(side, bad):  # noqa: ANN001
    diff = fic([], [credential(CRED_1)])
    diff[side] = bad
    snap = snapshot(event("Update application", APP_OBJECT, [diff]))
    assert not findings(snap, FIC)
    rows = snap["breach_audit_events"]["records"]
    record = next(row for row in rows if row["kind"] == "breach_audit_event")
    assert record["federated_credential_diffs"] == [{"state": "unparsable", "object_id": APP_OBJECT}]
    assert breach.credentials.federated_credential_coverage(snap, now=NOW, window_days=30) == ({FIC: "unparsable"}, {})


@pytest.mark.parametrize("bad", [None, 2, "", "[]", '"[] => [[Scope: Mail.Send]]"', '"[] => [[ClientId: junk, Scope:]]"'])
def test_unreadable_consent_leaves_a_gap(bad):  # noqa: ANN001
    snap = snapshot(event("Consent to application", PRINCIPAL, [{"displayName": "ConsentAction.Permissions", "newValue": bad}]))
    assert not findings(snap, CONSENT)
    record = next(row for row in snap["breach_audit_events"]["records"] if row["kind"] == "breach_audit_event")
    assert record["consent_grants"] == [{"state": "unparsable"}]
    assert breach.consent.recent_consent_coverage(snap, now=NOW, window_days=30) == ({CONSENT: "unparsable"}, {})


def test_unrelated_update_and_removal_leave_no_coverage_gap() -> None:
    for props in ([{"displayName": "KeyDescription"}], [fic([credential(CRED_1)], [])]):
        snap = snapshot(event("Update service principal", PRINCIPAL, props))
        assert not findings(snap, FIC)
        assert breach.credentials.federated_credential_coverage(snap, now=NOW, window_days=30) == ({}, {})


def test_old_and_failed_consents_do_not_raise() -> None:
    props = [grant("Mail.Send")]
    old = event("Consent to application", PRINCIPAL, props, time="2026-10-30T16:00:00Z")
    failed = event("Consent to application", PRINCIPAL, props, result="failure")
    for item in (old, failed):
        snap = snapshot(item, window_start="2026-10-30T00:00:00Z", covered_start="2026-10-30T00:00:00Z", retention_days=31)
        assert not findings(snap, CONSENT)
        assert breach.consent.recent_consent_coverage(snap, now=NOW, window_days=30) == ({}, {})


@pytest.mark.parametrize("activity", ["Consent to application", "Update application", "Update service principal"])
def test_missing_or_truncated_stream_only_gaps_its_rule(activity):  # noqa: ANN001
    for activities in (
        [{"activity": name, "status": "ok"} for name in ACTIVITIES if name != activity],
        [{"activity": name, "status": "ok", "collection_truncated": name == activity} for name in ACTIVITIES],
    ):
        snap = snapshot(activities=activities)
        consent, _ = breach.consent.recent_consent_coverage(snap, now=NOW, window_days=30)
        credentials, _ = breach.credentials.federated_credential_coverage(snap, now=NOW, window_days=30)
        assert {**consent, **credentials} == {CONSENT if activity == "Consent to application" else FIC: "collector_partial"}


@pytest.mark.parametrize(
    ("snap", "reason"),
    [
        ({}, "collector_partial"),
        (snapshot(covered_start="2026-11-23T00:00:00Z", retention_days=7), "audit_span_short:7"),
        (snapshot(covered_start="2026-10-31T00:30:00Z"), "audit_span_short:29"),
        (snapshot(window_start="2026-10-30T00:00:00Z", window_end="2026-11-29T00:00:00Z"), "audit_span_short:29"),
        (snapshot(covered_start="2026-12-01T00:00:00Z"), "collector_partial"),
    ],
)
def test_short_or_missing_audit_span_gaps_both_rules(snap, reason):  # noqa: ANN001
    assert breach.consent.recent_consent_coverage(snap, now=NOW, window_days=30) == ({CONSENT: reason}, {})
    assert breach.credentials.federated_credential_coverage(snap, now=NOW, window_days=30) == ({FIC: reason}, {})
    assert breach.credentials.credential_coverage(snap, now=NOW, window_days=30) == ({APP: reason}, {})
    assert not findings(snap, CONSENT)
    assert not findings(snap, FIC)


@pytest.mark.parametrize(("activity", "target"), [
    (SECRETS, APP_OBJECT), ("Update application - Certificates and secrets management", APP_OBJECT),
    ("Update application", APP_OBJECT), ("Add service principal credentials", PRINCIPAL), ("Update service principal", PRINCIPAL),
])
def test_an_added_key_is_reported_from_the_audit_log_whatever_its_start_date(activity, target):  # noqa: ANN001
    snap = snapshot(event(activity, target, [keys([CRED_1], [CRED_1, CRED_2])]))
    certificate = {"key_id": CRED_2, "start_date_time": "2026-06-01T00:00:00Z", "end_date_time": "2027-06-01T00:00:00Z"}
    snap["application_credential_objects"] = {"records": [{
        "id": target, "app_id": APP_ID, "display_name": "Build agent", "password_credentials": [], "key_credentials": [certificate],
    }]}
    hit, = findings(snap, APP)
    assert (hit["id"], hit["severity"]) == (f"breach:app_credential_added:{target}:{CRED_2}", "medium")
    assert hit["returned_value"]["still_present"] is True
    assert hit["returned_value"]["start_date_time"] == "2026-06-01T00:00:00Z"
    assert "CN=" not in json.dumps(hit)
    # A credential that also started in the window is raised once, from its start date.
    certificate["start_date_time"] = "2026-11-20T00:00:00Z"
    hit, = findings(snap, APP)
    assert hit["collector"] == "app_credentials"


def test_an_added_and_removed_key_is_still_reported_and_a_removal_alone_is_not() -> None:
    snap = snapshot(event(SECRETS, APP_OBJECT, [keys([], [CRED_1])]))
    snap["application_credential_objects"] = {"records": [{"id": APP_OBJECT, "app_id": APP_ID}]}
    snap["service_principals"] = {"records": [{"id": PRINCIPAL, "app_id": APP_ID}]}
    snap["role_assignments"] = {"records": [{
        "principal_id": PRINCIPAL, "role_definition_id": "62e90394-69f5-4237-9190-012177145e10",
    }]}
    hit, = findings(snap, APP)
    assert (hit["severity"], hit["returned_value"]["still_present"]) == ("high", False)
    removed = snapshot(event(SECRETS, APP_OBJECT, [keys([CRED_1], [])]), activities=ALL_STREAMS)
    assert not findings(removed, APP)
    assert breach.credentials.credential_coverage(removed, now=NOW, window_days=30) == ({}, {})


@pytest.mark.parametrize(("activity", "props"), [
    ("Update application", [{"displayName": "KeyDescription"}]),
    ("Update application", [{"displayName": "KeyDescription", "oldValue": "[]", "newValue": '["[KeyIdentifier=x,KeyType=Password]"]'}]),
    ("Update application", [{"displayName": "Included Updated Properties", "newValue": '"KeyDescription"'}]),
    (SECRETS, [{"displayName": "DisplayName", "newValue": '"x"'}]),
])
def test_an_unreadable_key_change_leaves_a_gap(activity, props):  # noqa: ANN001
    snap = snapshot(event(activity, APP_OBJECT, props), activities=ALL_STREAMS)
    assert not findings(snap, APP)
    assert breach.credentials.credential_coverage(snap, now=NOW, window_days=30) == ({APP: "unparsable"}, {})


def test_a_bundle_saved_before_key_changes_were_kept_leaves_a_gap() -> None:
    row = breach.sanitise_audit_row(event("Update application", APP_OBJECT, [fic([], [])]))
    del row["targetResources"][0]["key_credential_diff"]
    snap = snapshot(row, activities=ALL_STREAMS)
    assert breach.credentials.credential_coverage(snap, now=NOW, window_days=30) == ({APP: "unparsable"}, {})
    # Its read did not ask for the secrets activities either.
    assert breach.credentials.credential_coverage(snapshot(), now=NOW, window_days=30) == ({APP: "collector_partial"}, {})
