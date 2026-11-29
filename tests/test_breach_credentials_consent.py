"""Breach sweep B2: credential rules and the unverified high-scope consent rule."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from azure_tenant_audit import breach
from azure_tenant_audit.breach import consent, credentials
from azure_tenant_audit.findings import _normalized_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
OWN = "11111111-0000-4000-8000-000000000001"
OTHER = "22222222-0000-4000-8000-000000000002"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
ROLE_MANAGEMENT_RW = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"


def _ago(days: float) -> str:
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _section(*records: dict[str, Any]) -> dict[str, Any]:
    return {"records": list(records)}


def _cred(key: str, start: float, end: float | None = None, name: str = "secret") -> dict[str, Any]:
    return {"key_id": key, "display_name": name, "start_date_time": _ago(start), "end_date_time": _ago(end) if end is not None else None}


def _run(rule, snapshot: dict[str, Any], window: int = 30) -> list[dict[str, Any]]:
    return rule(snapshot, now=NOW, window_days=window)


def _sp_cred(sp_id: str, owner: str, *, password=(), key=(), tags=(), app_id: str | None = None) -> dict[str, Any]:
    return {"id": sp_id, "display_name": f"sp-{sp_id}", "app_id": app_id or f"app-{sp_id}", "app_owner_organization_id": owner,
            "password_credentials": list(password), "key_credentials": list(key), "tags": list(tags)}


def test_the_rules_register_on_import_and_the_catalogue_names_them() -> None:
    names = {rule.__name__ for rule in breach._REGISTRY["m365"]}
    assert {"first_party_sp_credential", "sp_credential_added", "privileged_app_credential_added",
            "unverified_app_high_scope_consent"} <= names
    ids = {rule_id for signal in breach.catalogue("m365") if signal["id"] in (credentials.SIGNAL_ID, consent.SIGNAL_ID)
           for rule_id in signal["rule_ids"]}
    assert {"breach.first_party_sp_credential", "breach.sp_credential_added",
            "breach.privileged_app_credential_added", "breach.unverified_app_high_scope_consent"} == ids


def test_first_party_principal_credential_is_high_and_old_keys_are_not_new() -> None:
    snapshot = {"service_principal_credential_objects": _section(
        _sp_cred("sp1", MICROSOFT, password=[_cred("p1", 400)], key=[_cred("k-old", 400), _cred("k-new", 3)]),
        _sp_cred("sp2", OTHER, password=[_cred("p2", 400)]),
    )}
    found = _run(credentials.first_party_sp_credential, snapshot)
    assert sorted(f["returned_value"]["key_id"] for f in found) == ["k-new", "p1"]
    assert {f["severity"] for f in found} == {"high"}
    assert {f["rule_id"] for f in found} == {"breach.first_party_sp_credential"}
    assert found[0]["category"] == "persistence" and found[0]["control_ids"]
    assert _run(credentials.first_party_sp_credential, {}) == []


def test_first_party_exception_list_clears_an_app() -> None:
    snapshot = {"service_principal_credential_objects": _section(_sp_cred("sp1", MICROSOFT, password=[_cred("p1", 400)], app_id="APP-X"))}
    assert len(_run(credentials.first_party_sp_credential, snapshot)) == 1
    original = credentials._parameters
    credentials._parameters = lambda: {"microsoft_tenant_ids": [MICROSOFT], "first_party_exceptions": ["app-x"]}
    try:
        assert _run(credentials.first_party_sp_credential, snapshot) == []
    finally:
        credentials._parameters = original


SAML_TAG = "WindowsAzureActiveDirectoryCustomSingleSignOnApplication"
SAML_NAME = "CN=Microsoft Azure Federated SSO Certificate"


def _saml_pair(key: str, start: float = 5) -> list[dict[str, Any]]:
    """The certificate Entra generates for SAML SSO: a signing and a verification X.509 key with one name and validity."""
    return [{**_cred(key + suffix, start, end=-1090, name=SAML_NAME), "type": "AsymmetricX509Cert"} for suffix in ("", "-verify")]


def test_sp_credential_severity_follows_privilege_and_skips_first_party_and_saml() -> None:
    snapshot = {
        "service_principal_credential_objects": _section(
            _sp_cred("plain", OTHER, password=[_cred("a", 5)]),
            _sp_cred("admin", OTHER, key=[_cred("b", 5)]),
            _sp_cred("old", OTHER, password=[_cred("c", 90)]),
            _sp_cred("ms", MICROSOFT, password=[_cred("d", 5)]),
            _sp_cred("saml", OTHER, key=_saml_pair("e"), tags=[SAML_TAG]),
        ),
        "role_assignments": _section({"principal_id": "admin", "role_definition_id": GLOBAL_ADMIN, "directory_scope_id": "/"}),
    }
    found = {f["returned_value"]["key_id"]: f["severity"] for f in _run(credentials.sp_credential_added, snapshot)}
    assert found == {"a": "medium", "b": "high", "e": "low", "e-verify": "low"}
    # a window of 100 days brings the old credential in; 2 days leaves none
    assert "c" in {f["returned_value"]["key_id"] for f in _run(credentials.sp_credential_added, snapshot, 100)}
    assert _run(credentials.sp_credential_added, snapshot, 2) == []


def _privileged_app_snapshot(app_credentials: list[dict[str, Any]], *, with_privilege: bool = True) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "service_principals": _section({"id": "sp-app", "app_id": "app-1"}, {"id": "sp-quiet", "app_id": "app-2"}),
        "application_credential_objects": _section(
            {"id": "obj-1", "display_name": "Integration", "app_id": "app-1", "password_credentials": app_credentials, "key_credentials": []},
            {"id": "obj-2", "display_name": "Quiet", "app_id": "app-2", "password_credentials": [_cred("q", 2)], "key_credentials": []},
        ),
    }
    if with_privilege:
        snapshot["application_consents"] = _section({
            "source_name": "servicePrincipalAppRoleAssignments", "principal_id": "sp-app", "app_role_id": ROLE_MANAGEMENT_RW,
        })
    return snapshot


def test_privileged_app_credential_is_high_and_a_rotation_is_medium() -> None:
    fresh = _privileged_app_snapshot([_cred("new", 4)])
    found = _run(credentials.privileged_app_credential_added, fresh)
    assert [(f["returned_value"]["key_id"], f["severity"]) for f in found] == [("new", "high")]
    assert found[0]["returned_value"]["privileged_roles"] == ["RoleManagement.ReadWrite.Directory"]

    rotation = _privileged_app_snapshot([_cred("old", 200, end=-10), _cred("new", 4)])
    # the old secret ends 14 days after the new one starts, so the new one reads as a rotation
    rotation["application_credential_objects"]["records"][0]["password_credentials"][0]["end_date_time"] = _ago(-10)
    assert [f["severity"] for f in _run(credentials.privileged_app_credential_added, rotation)] == ["medium"]

    distant = _privileged_app_snapshot([_cred("old", 200, end=100), _cred("new", 4)])
    assert [f["severity"] for f in _run(credentials.privileged_app_credential_added, distant)] == ["high"]
    assert _run(credentials.privileged_app_credential_added, _privileged_app_snapshot([_cred("new", 90)])) == []


def test_privileged_app_credential_without_privilege_evidence_raises_nothing() -> None:
    assert _run(credentials.privileged_app_credential_added, _privileged_app_snapshot([_cred("new", 4)], with_privilege=False)) == []


def _consent_snapshot(*, scope="Mail.Send offline_access", verified="unverified", owner=OTHER, own_known=True) -> dict[str, Any]:
    client: dict[str, Any] = {"id": "client", "app_id": "client-app", "display_name": "Mail Helper", "app_owner_organization_id": owner}
    if verified:
        client["verified_publisher_state"] = verified
    snapshot: dict[str, Any] = {
        "service_principals": _section(client, {"id": "mine", "app_id": "my-app", "app_owner_organization_id": OWN}),
        "application_consents": _section({"id": "g1", "source_name": "oauth2PermissionGrants", "service_principal_id": "client",
                                          "service_principal_name": "Mail Helper", "scope": scope, "consent_type": "AllPrincipals"}),
    }
    if own_known:
        snapshot["applications"] = _section({"id": "reg", "app_id": "my-app"})
    return snapshot


def test_unverified_high_scope_consent_is_raised_once_with_its_scopes() -> None:
    found = _run(consent.unverified_app_high_scope_consent, _consent_snapshot())
    assert len(found) == 1
    assert found[0]["rule_id"] == "breach.unverified_app_high_scope_consent" and found[0]["severity"] == "high"
    assert found[0]["returned_value"]["high_risk_scopes"] == ["Mail.Send"]
    assert found[0]["id"] == "breach:unverified_app_high_scope_consent:g1"


def test_consent_rule_is_quiet_for_every_benign_look_alike() -> None:
    quiet = [
        _consent_snapshot(verified="verified"),
        _consent_snapshot(owner=MICROSOFT),
        _consent_snapshot(owner=OWN),
        _consent_snapshot(scope="User.Read openid offline_access"),
        _consent_snapshot(verified=""),  # publisher state never read
        _consent_snapshot(own_known=False),  # this tenant's id cannot be told
        {},
    ]
    assert [_run(consent.unverified_app_high_scope_consent, snapshot) for snapshot in quiet] == [[]] * len(quiet)
    assert {"Mail.Send", "EWS.AccessAsUser.All", "full_access_as_user", "Mail.ReadWrite"} <= consent.high_scopes()
    assert "User.Read" not in consent.high_scopes()


def test_normaliser_keeps_publisher_state_and_owner_tenant_and_the_rules_fire_end_to_end() -> None:
    graph_sp = {"id": "graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph",
                "appOwnerOrganizationId": MICROSOFT, "verifiedPublisher": {"displayName": "Microsoft", "verifiedPublisherId": "1"}}
    mine = {"id": "mine", "appId": "my-app", "displayName": "Mine", "appOwnerOrganizationId": OWN,
            "verifiedPublisher": {"displayName": None, "verifiedPublisherId": None}}
    rogue = {"id": "rogue", "appId": "rogue-app", "displayName": "Rogue Mail", "appOwnerOrganizationId": OTHER,
             "verifiedPublisher": {"displayName": None, "verifiedPublisherId": None}}
    legacy = {"id": "legacy", "appId": "legacy-app", "displayName": "Legacy", "appOwnerOrganizationId": OTHER}
    payloads = {
        "identity": {"applications": {"value": [{"id": "reg", "appId": "my-app", "displayName": "Mine"}]}},
        "app_consent": {
            "servicePrincipals": {"value": [graph_sp, mine, rogue, legacy]},
            "oauth2PermissionGrants": {"value": [
                {"id": "grant-rogue", "clientId": "rogue", "resourceId": "graph", "scope": "Mail.Send", "consentType": "AllPrincipals"},
                {"id": "grant-legacy", "clientId": "legacy", "resourceId": "graph", "scope": "Mail.Send", "consentType": "AllPrincipals"},
            ]},
        },
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads=payloads)
    by_id = {row["id"]: row for row in snapshot["service_principals"]["records"]}
    assert by_id["graph"]["verified_publisher_state"] == "verified" and by_id["graph"]["verified_publisher"] == "Microsoft"
    assert by_id["rogue"]["verified_publisher_state"] == "unverified" and "verified_publisher" not in by_id["rogue"]
    assert by_id["rogue"]["app_owner_organization_id"] == OTHER
    assert "verified_publisher_state" not in by_id["legacy"]

    findings = [f for f in _normalized_findings(snapshot, now=NOW, breach_window_days=30) if f["rule_id"].startswith("breach.")]
    assert [f["id"] for f in findings] == ["breach:unverified_app_high_scope_consent:grant-rogue"]


def test_only_a_verified_generated_saml_certificate_on_a_non_tier0_principal_is_low() -> None:
    lone = {**_cred("lone", 5, end=-1090, name=SAML_NAME), "type": "AsymmetricX509Cert"}
    snapshot = {
        "service_principal_credential_objects": _section(
            # A password named like the SAML certificate is never downgraded.
            _sp_cred("pw", OTHER, password=[_cred("pw", 5, name=SAML_NAME)], tags=[SAML_TAG]),
            # One key with the name alone is not the generated pair.
            _sp_cred("one", OTHER, key=[lone], tags=[SAML_TAG]),
            # The pair without the SAML SSO tag is not an SSO certificate.
            _sp_cred("untagged", OTHER, key=_saml_pair("untagged")),
            # A tier-0 principal keeps its high severity, generated certificate or not.
            _sp_cred("tier0", OTHER, key=_saml_pair("tier0"), tags=[SAML_TAG]),
            _sp_cred("sso", OTHER, key=_saml_pair("sso"), tags=[SAML_TAG]),
        ),
        "role_assignments": _section({"principal_id": "tier0", "role_definition_id": GLOBAL_ADMIN, "directory_scope_id": "/"}),
    }
    found = {f["returned_value"]["key_id"]: f["severity"] for f in _run(credentials.sp_credential_added, snapshot)}
    assert found == {"pw": "medium", "lone": "medium", "untagged": "medium", "untagged-verify": "medium",
                     "tier0": "high", "tier0-verify": "high", "sso": "low", "sso-verify": "low"}
    # With no privilege evidence tier-0 cannot be ruled out, so nothing is downgraded.
    unknown = {"service_principal_credential_objects": _section(_sp_cred("sso", OTHER, key=_saml_pair("sso"), tags=[SAML_TAG]))}
    assert {f["severity"] for f in _run(credentials.sp_credential_added, unknown)} == {"medium"}


def test_a_risky_grant_whose_client_state_was_not_read_is_a_gap_never_clear() -> None:
    assert consent.gaps(_consent_snapshot()) == {}
    for snapshot in (_consent_snapshot(verified=""), _consent_snapshot(owner="")):
        assert consent.gaps(snapshot) == {consent.RULE_ID: "client_state_unknown"}
    missing_client = _consent_snapshot()
    missing_client["service_principals"]["records"] = missing_client["service_principals"]["records"][1:]
    assert consent.gaps(missing_client) == {consent.RULE_ID: "client_state_unknown"}
    # A verified publisher, or a trusted owner, clears a grant on its own; a harmless scope needs nothing.
    for quiet in (_consent_snapshot(verified="verified", owner=""), _consent_snapshot(verified="", owner=OWN),
                  _consent_snapshot(verified="", owner=MICROSOFT), _consent_snapshot(verified="", scope="User.Read")):
        assert consent.gaps(quiet) == {}
    # Judged per grant: one unreadable grant does not hide another grant's finding, and the gap stays.
    mixed = _consent_snapshot()
    mixed["application_consents"]["records"].append(
        {"id": "g2", "source_name": "oauth2PermissionGrants", "service_principal_id": "ghost", "scope": "Mail.Send"})
    assert [f["id"] for f in _run(consent.unverified_app_high_scope_consent, mixed)] == [
        "breach:unverified_app_high_scope_consent:g1"]
    assert consent.gaps(mixed) == {consent.RULE_ID: "client_state_unknown"}
