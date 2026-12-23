from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from azure_tenant_audit.collection_gaps import sample_only
from azure_tenant_audit.collectors.app_credentials import AppCredentialsCollector
from azure_tenant_audit.offline_replay import (
    replay_collector_status,
    replay_coverage_rows,
)


def _iso(delta_days: int) -> str:
    return (datetime.now(tz=UTC) + timedelta(days=delta_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


class _FakeClient:
    def __init__(
        self,
        applications: list[dict[str, Any]] | None = None,
        service_principals: list[dict[str, Any]] | None = None,
        federated: dict[str, list[dict[str, Any]]] | None = None,
        owners: dict[str, list[dict[str, Any]]] | None = None,
        signin_activities: list[dict[str, Any]] | Exception | None = None,
    ) -> None:
        self._signin_activities = signin_activities if signin_activities is not None else []
        self._applications = applications or []
        self._service_principals = service_principals or []
        self._federated = federated or {}
        self._owners = owners or {}
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.calls.append((path, dict(params or {})))
        if path == "/applications":
            return list(self._applications)
        if path == "/servicePrincipals":
            return list(self._service_principals)
        if path == "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities":
            if isinstance(self._signin_activities, Exception):
                raise self._signin_activities
            return list(self._signin_activities)
        object_id = path.split("/")[2]
        if path == f"/applications/{object_id}/federatedIdentityCredentials":
            return list(self._federated.get(object_id, []))
        if path in {f"/applications/{object_id}/owners?$select=id", f"/servicePrincipals/{object_id}/owners?$select=id"}:
            return list(self._owners.get(object_id, []))
        raise AssertionError(f"unexpected path: {path}")


def test_collector_collects_application_credentials_and_redirect_uris() -> None:
    applications = [
        {
            "id": "app-1",
            "displayName": "Build Bot",
            "appId": "11111111-1111-1111-1111-111111111111",
            "signInAudience": "AzureADMyOrg",
            "passwordCredentials": [
                {"keyId": "secret-1", "endDateTime": _iso(15), "displayName": "rotate me"}
            ],
            "keyCredentials": [
                {"keyId": "cert-1", "endDateTime": _iso(400)}
            ],
            "web": {"redirectUris": ["https://contoso.com/callback", "http://example.com/callback"]},
            "spa": {"redirectUris": []},
            "publicClient": {"redirectUris": []},
        }
    ]
    client = _FakeClient(applications=applications, owners={"app-1": [{"id": "owner-1"}]})

    collector = AppCredentialsCollector()
    result = collector.run({"client": client, "top": 100})

    assert result.status == "ok"
    apps = result.payload["applicationCredentials"]["value"]
    assert apps[0]["id"] == "app-1"
    assert apps[0]["password_credentials"][0]["key_id"] == "secret-1"
    assert any(uri["scheme"] == "http" for uri in apps[0]["redirect_uris"])
    assert apps[0]["owner_count"] == 1


def test_collector_records_federated_identity_credentials() -> None:
    applications = [
        {
            "id": "app-1",
            "displayName": "GitHub Actions OIDC",
            "appId": "1",
            "signInAudience": "AzureADMyOrg",
            "passwordCredentials": [],
            "keyCredentials": [],
            "web": {"redirectUris": []},
        }
    ]
    federated = {
        "app-1": [
            {
                "id": "fed-1",
                "name": "github-main",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:contoso/app:ref:refs/heads/main",
                "audiences": ["api://AzureADTokenExchange"],
            }
        ]
    }
    client = _FakeClient(applications=applications, federated=federated, owners={"app-1": []})

    collector = AppCredentialsCollector()
    result = collector.run({"client": client, "top": 100})

    apps = result.payload["applicationCredentials"]["value"]
    assert apps[0]["federated_credentials"][0]["issuer"] == "https://token.actions.githubusercontent.com"


def test_collector_handles_graph_failure_gracefully() -> None:
    from azure_tenant_audit.graph import GraphError

    class _FailingClient:
        def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            raise GraphError("forbidden", status=403, request=path)

    collector = AppCredentialsCollector()
    result = collector.run({"client": _FailingClient(), "top": 100})

    assert result.status == "partial"
    coverage = result.coverage or []
    assert any(row["status"] == "failed" and row["error_class"] == "insufficient_permissions" for row in coverage)


def test_an_unread_per_object_list_is_unknown_not_empty() -> None:
    applications = [
        {"id": "app-1", "displayName": "App", "appId": "1", "signInAudience": "AzureADMyOrg", "passwordCredentials": [], "keyCredentials": [], "web": {"redirectUris": []}}
    ]

    class _GetAllOnly:
        def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            if path == "/applications":
                return applications
            if path == "/servicePrincipals":
                return []
            raise AssertionError(path)

    collector = AppCredentialsCollector()
    result = collector.run({"client": _GetAllOnly(), "top": 100})

    apps = result.payload["applicationCredentials"]["value"]
    assert result.status == "partial"
    assert apps[0]["owner_count"] is None
    assert apps[0]["federated_credentials"] is None


def _signin_app() -> dict[str, Any]:
    return {
        "id": "app-1",
        "displayName": "Old App",
        "appId": "AAAA-1111",
        "createdDateTime": "2020-01-01T00:00:00Z",
        "signInAudience": "AzureADMyOrg",
        "passwordCredentials": [],
        "keyCredentials": [],
        "web": {"redirectUris": []},
    }


def test_collector_wires_service_principal_signin_activity_from_beta_report() -> None:
    client = _FakeClient(
        applications=[_signin_app()],
        signin_activities=[
            {
                "appId": "aaaa-1111",
                "lastSignInActivity": {"lastSignInDateTime": "2024-01-01T00:00:00Z"},
                "applicationAuthenticationClientSignInActivity": {"lastSignInDateTime": "2024-03-01T00:00:00Z"},
            }
        ],
    )
    result = AppCredentialsCollector().run({"client": client, "top": 100})

    assert result.status == "ok"
    app = result.payload["applicationCredentials"]["value"][0]
    assert app["signin_data_available"] is True
    assert app["last_signin_at"] == "2024-03-01T00:00:00Z"
    signin_rows = [row for row in result.coverage or [] if row["name"] == "servicePrincipalSignInActivities"]
    assert signin_rows[0]["api_version"] == "beta"
    assert signin_rows[0]["endpoint"] == "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities"


def test_collector_marks_signin_unavailable_when_beta_report_is_gated() -> None:
    from azure_tenant_audit.graph import GraphError

    client = _FakeClient(
        applications=[_signin_app()],
        signin_activities=GraphError("Forbidden", status=403, request="servicePrincipalSignInActivities"),
    )
    result = AppCredentialsCollector().run({"client": client, "top": 100})

    app = result.payload["applicationCredentials"]["value"][0]
    assert app["signin_data_available"] is False
    assert "last_signin_at" not in app
    signin_row = next(row for row in result.coverage or [] if row["name"] == "servicePrincipalSignInActivities")
    assert signin_row["status"] == "failed"
    assert signin_row["capability_gated"] is True
    assert signin_row["error_class"] == "insufficient_permissions"
    # The payload names the gap too, so a replay of it is partial like the live run.
    rows = replay_coverage_rows("app_credentials", result.payload)
    assert [(row["name"], row["error_class"]) for row in rows] == [
        ("servicePrincipalSignInActivities", "insufficient_permissions")
    ]
    assert replay_collector_status(rows) == "partial"


def test_dormant_finding_fires_end_to_end_from_collected_signin_activity() -> None:
    from azure_tenant_audit.findings import build_findings
    from azure_tenant_audit.normalize import build_normalized_snapshot

    client = _FakeClient(
        applications=[_signin_app()],
        signin_activities=[{"appId": "AAAA-1111", "lastSignInActivity": {"lastSignInDateTime": "2021-01-01T00:00:00Z"}}],
    )
    result = AppCredentialsCollector().run({"client": client, "top": 100})
    snapshot = build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"app_credentials": result.payload}
    )
    findings = build_findings([], normalized_snapshot=snapshot)
    assert any(item["rule_id"] == "app_credentials.credential_dormant" for item in findings)


class _LargeTenant:
    """400 applications and 400 service principals, in pages of 100, with per-object reads through $batch."""

    def __init__(self) -> None:
        self.pages = 0
        self.batched: list[str] = []

    def iter_items(self, path: str, params: Any = None, *, result_limit: int | None = None) -> Any:
        for index in range(400 if result_limit is None else min(result_limit, 400)):
            self.pages += index % 100 == 0
            yield {"id": f"object-{index}", "displayName": "App", "appId": f"app-{index}"}

    def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self.batched += [request["path"] for request in requests]
        return [{"status": 200, "body": {"value": []}} for _ in requests]


def test_a_row_limit_bounds_the_lists_and_the_per_object_reads() -> None:
    client = _LargeTenant()
    result = AppCredentialsCollector().run({"client": client, "top": 5})

    assert client.pages == 3 and len(client.batched) == 15
    assert result.status == "partial"
    rows = {row["name"]: row for row in result.coverage or []}
    assert rows["applications"]["truncation_reason"] == rows["servicePrincipals"]["truncation_reason"] == "operator_limit"
    section = result.payload["applicationCredentials"]
    assert len(section["value"]) == 5 and section["collection_truncated"] is True
    # The sign-ins of the apps past the cut were not read, so no app may be called dormant.
    assert all(app["signin_data_available"] is False for app in section["value"])


def test_a_preflight_limit_is_a_sample_not_a_gap() -> None:
    client = _LargeTenant()
    with sample_only():
        result = AppCredentialsCollector().run({"client": client, "top": 5, "page_size": 5})

    assert client.pages == 3 and len(client.batched) == 15
    assert result.status == "ok"
    section = result.payload["applicationCredentials"]
    assert section["bounded_sample"] is True and section["collection_truncated"] is False
    assert all(app["signin_data_available"] is False for app in section["value"])
