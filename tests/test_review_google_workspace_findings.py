"""Deep-review regressions for Google Workspace findings (alerts, logins, OAuth scopes, POP, super admins)."""
from __future__ import annotations

from typing import Any

import pytest

from auditex.google_workspace.findings import build_google_findings
from auditex.google_workspace.normalize import build_google_normalized_snapshot


def _findings(payloads: dict[str, Any], **kwargs: Any) -> list[dict[str, Any]]:
    snapshot = build_google_normalized_snapshot(
        tenant_name="Example", run_id="run-1", collector_payloads=payloads, domain="example.com", **kwargs
    )
    return build_google_findings(snapshot)


def _rule_ids(findings: list[dict[str, Any]]) -> list[str]:
    return [str(item.get("rule_id")) for item in findings]


# ---- R011: closed or deleted Alert Center alerts are not active -----------------------------------------------


def _alert(alert_id: str, *, status: str | None, deleted: bool | None = None) -> dict[str, Any]:
    alert: dict[str, Any] = {"alertId": alert_id, "type": "Suspicious login", "metadata": {"severity": "HIGH"}}
    if status is not None:
        alert["metadata"]["status"] = status
    if deleted is not None:
        alert["deleted"] = deleted
    return alert


@pytest.mark.parametrize("status", ["CLOSED", "closed"])
def test_r011_closed_alert_is_not_reported_as_active(status: str) -> None:
    findings = _findings({"google_alert_center": {"alerts": {"value": [_alert("a-1", status=status)]}}})
    assert "google.alert_active" not in _rule_ids(findings)


def test_r011_open_alerts_are_still_reported() -> None:
    alerts = [_alert("a-1", status="NOT_STARTED"), _alert("a-2", status="IN_PROGRESS"), _alert("a-3", status=None)]
    findings = _findings({"google_alert_center": {"alerts": {"value": alerts}}})
    assert _rule_ids(findings).count("google.alert_active") == 3


def test_r011_deleted_alert_is_not_collected_as_active() -> None:
    from auditex.google_workspace.client import GoogleWorkspaceClient

    class _Request:
        def execute(self) -> dict[str, Any]:
            return {"alerts": [_alert("a-1", status="NOT_STARTED", deleted=True), _alert("a-2", status="NOT_STARTED")]}

    class _Alerts:
        def list(self, **_kwargs: Any) -> _Request:
            return _Request()

    client = GoogleWorkspaceClient(credentials=None)
    assert client._services is not None
    client._services[("alertcenter", "v1beta1")] = type("S", (), {"alerts": lambda self: _Alerts()})()
    alerts = client.list_alerts()
    assert [alert["alertId"] for alert in alerts] == ["a-2"]
    findings = _findings({"google_alert_center": {"alerts": {"value": list(alerts)}}})
    assert _rule_ids(findings).count("google.alert_active") == 1


# ---- R012: a passed 2-step verification challenge is not a suspicious login --------------------------------


def _login(event: str, *, status: str | None = None) -> dict[str, Any]:
    parameters = [{"name": "login_challenge_status", "value": status}] if status else []
    return {"id": {"uniqueQualifier": f"{event}-{status}"}, "actor": {"email": "user@example.com"},
            "events": [{"name": event, "parameters": parameters}]}


def _login_findings(*activities: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item for item in _findings({"google_reports": {"loginActivities": {"value": list(activities)}}})
        if item.get("rule_id") == "google.login_suspicious_event"
    ]


def test_r012_passed_login_challenge_is_not_suspicious() -> None:
    assert _login_findings(_login("login_challenge", status="Challenge Passed")) == []


def test_r012_failed_login_challenge_is_suspicious() -> None:
    assert len(_login_findings(_login("login_challenge", status="Challenge Failed"))) == 1


@pytest.mark.parametrize(
    "event",
    ["suspicious_login", "suspicious_login_activity", "suspicious_login_less_secure_app", "suspicious_programmatic_login",
     "gov_attack_warning", "account_disabled_hijacked", "account_disabled_password_leak",
     "user_signed_out_due_to_suspicious_session_cookie"],
)
def test_r012_google_suspicious_login_events_are_reported(event: str) -> None:
    assert len(_login_findings(_login(event))) == 1


@pytest.mark.parametrize(("suspicious", "found"), [(True, 1), (False, 0)])
def test_a_successful_login_google_marked_suspicious_is_reported(suspicious: bool, found: int) -> None:
    login = _login("login_success")
    login["events"][0]["parameters"] = [{"name": "is_suspicious", "boolValue": suspicious}]
    assert len(_login_findings(login)) == found


@pytest.mark.parametrize(("event", "found"), [
    ("GRANT_DELEGATED_ADMIN_PRIVILEGES", 1), ("ADD_PRIVILEGE", 1), ("UPDATE_ROLE", 1), ("CHANGE_PASSWORD", 0),
])
def test_an_event_that_widens_admin_rights_is_reported(event: str, found: int) -> None:
    findings = _findings({"google_reports": {"adminActivities": {"value": [_login(event)]}}})
    assert _rule_ids(findings).count("google.admin_privilege_event") == found


# ---- R013: the broad Gmail scopes are high-risk OAuth grants ------------------------------------------------


def _grant_findings(scopes: list[str]) -> list[dict[str, Any]]:
    payload = {
        "google_directory": {
            "users": {"value": [{"id": "u1", "primaryEmail": "user@example.com"}]},
            "oauthGrants": {"value": [{"userKey": "user@example.com", "clientId": "app-1", "displayText": "App", "scopes": scopes}]},
        }
    }
    return [item for item in _findings(payload) if item.get("rule_id") == "google.oauth_high_risk_scope"]


@pytest.mark.parametrize(
    "scope",
    [
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://www.googleapis.com/auth/gmail.send",
        "https://www.googleapis.com/auth/gmail.compose",
        "https://www.googleapis.com/auth/gmail.insert",
        "https://www.googleapis.com/auth/gmail.settings.basic",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.settings.sharing",
        "https://www.googleapis.com/auth/drive",
        "https://www.googleapis.com/auth/drive.readonly",
        "https://www.googleapis.com/auth/drive.metadata.readonly",
    ],
)
def test_r013_each_mail_scope_is_a_high_risk_grant(scope: str) -> None:
    assert len(_grant_findings([scope])) == 1


@pytest.mark.parametrize(
    "scope",
    ["https://www.googleapis.com/auth/userinfo.email", "openid", "https://mail.google.com.example.net/",
     "https://www.googleapis.com/auth/drive.file", "https://www.googleapis.com/auth/drive.appdata",
     "https://www.googleapis.com/auth/drive.install"],
)
def test_r013_narrow_or_lookalike_scopes_are_not_high_risk(scope: str) -> None:
    assert _grant_findings([scope]) == []


# ---- R116: Gmail's camelCase "POP access not set" value is not POP enabled ---------------------------------


def _pop_findings(access_window: str) -> list[dict[str, Any]]:
    payload = {"google_gmail_settings": {"mailboxSettings": {"value": [
        {"userEmail": "user@example.com", "pop": {"accessWindow": access_window}}
    ]}}}
    return [item for item in _findings(payload) if item.get("rule_id") == "google.gmail_pop_enabled"]


@pytest.mark.parametrize("access_window", ["accessWindowUnspecified", "ACCESS_WINDOW_UNSPECIFIED", "disabled"])
def test_r116_pop_not_set_is_not_enabled(access_window: str) -> None:
    assert _pop_findings(access_window) == []


@pytest.mark.parametrize("access_window", ["allMail", "fromNowOn"])
def test_r116_pop_enabled_is_still_reported(access_window: str) -> None:
    assert len(_pop_findings(access_window)) == 1


# ---- R117: no super admin singleton is asserted from a users list cut short ---------------------------------


def _admin_payload() -> dict[str, Any]:
    return {"google_directory": {"users": {"value": [
        {"id": "u1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True, "isEnrolledIn2Sv": True},
        {"id": "u2", "primaryEmail": "user@example.com", "isAdmin": False, "isEnforcedIn2Sv": True, "isEnrolledIn2Sv": True},
    ]}}}


def _cut_users_row() -> dict[str, Any]:
    from azure_tenant_audit.collectors.base import record_truncation

    row = {"collector": "google_directory", "name": "users", "type": "google", "endpoint": "admin.directory.users.list",
           "status": "ok", "item_count": 2, "result_limit": 2}
    record_truncation(row, list_name="users", rows=2, limit=2)
    return row


def test_r117_singleton_is_not_asserted_from_a_cut_users_list() -> None:
    findings = _findings(_admin_payload(), coverage_rows=[_cut_users_row()], top_limit=2)
    assert "google.super_admin_singleton" not in _rule_ids(findings)


def test_r117_singleton_is_still_reported_from_a_complete_users_list() -> None:
    assert "google.super_admin_singleton" in _rule_ids(_findings(_admin_payload()))


@pytest.mark.parametrize("state", ["suspended", "archived"])
def test_a_super_admin_who_cannot_sign_in_is_no_second_super_admin_and_no_two_step_failure(state: str) -> None:
    payload = _admin_payload()
    payload["google_directory"]["users"]["value"].append(
        {"id": "u3", "primaryEmail": "old@example.com", "isAdmin": True, state: True, "isEnforcedIn2Sv": False,
         "isEnrolledIn2Sv": False})
    findings = {item["rule_id"]: item for item in _findings(payload)}
    assert findings["google.super_admin_singleton"]["returned_value"] == {
        "active_super_admin": "admin@example.com", "inactive_super_admins": ["old@example.com"]}
    assert findings["google.suspended_admin"]["affected_objects"] == ["old@example.com"]
    assert not {"google.admin_2sv_not_enforced", "google.admin_2sv_not_enrolled"} & findings.keys()


@pytest.mark.parametrize("flag", [None, "false", "absent"])
def test_an_admin_flag_google_did_not_return_is_unknown_and_never_not_an_admin(flag: str | None) -> None:
    payload = _admin_payload()
    user = payload["google_directory"]["users"]["value"][1]
    if flag == "absent":
        del user["isAdmin"]
    else:
        user["isAdmin"] = flag
    findings = _findings(payload)
    assert "google.super_admin_singleton" not in _rule_ids(findings)
    (unknown,) = [item for item in findings if item["id"] == "google.evidence_unknown:user_admin_flag"]
    assert unknown["affected_objects"] == ["user@example.com"]
    assert {"google.super_admin_sprawl", "google.admin_2sv_not_enforced"} <= set(
        unknown["returned_value"]["rules_not_evaluated"])
