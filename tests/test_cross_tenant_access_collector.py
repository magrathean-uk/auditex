from __future__ import annotations

from typing import Any

import pytest

from azure_tenant_audit.api_inventory import ApiInventoryRecorder, observe_audit_events
from azure_tenant_audit.collectors.cross_tenant_access import CrossTenantAccessCollector
from azure_tenant_audit.graph import GraphError

PARTNER = "11111111-1111-1111-1111-111111111111"
SYNC_PATH = "/policies/crossTenantAccessPolicy/partners/11111111-1111-1111-1111-111111111111/identitySynchronization"


class _FakeClient:
    def __init__(
        self,
        *,
        root: dict[str, Any] | Exception,
        default_policy: dict[str, Any] | Exception,
        partners: list[dict[str, Any]] | Exception,
        sync: dict[str, Any] | None = None,
    ) -> None:
        self._root = root
        self._default = default_policy
        self._partners = partners
        self._sync = sync if sync is not None else {
            SYNC_PATH: {"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": True}, "displayName": "Do not retain"}
        }
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def get_json(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> dict[str, Any]:
        self.calls.append((path, dict(params or {})))
        if path == "/policies/crossTenantAccessPolicy":
            if isinstance(self._root, Exception):
                raise self._root
            return self._root
        if path == "/policies/crossTenantAccessPolicy/default":
            if isinstance(self._default, Exception):
                raise self._default
            return self._default
        if path in self._sync:
            answer = self._sync[path]
            if isinstance(answer, Exception):
                raise answer
            return answer
        raise AssertionError(f"unexpected path: {path}")

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.calls.append((path, dict(params or {})))
        if path == "/policies/crossTenantAccessPolicy/partners":
            if isinstance(self._partners, Exception):
                raise self._partners
            return list(self._partners)
        raise AssertionError(f"unexpected path: {path}")


def test_collector_returns_root_default_and_partners() -> None:
    client = _FakeClient(
        root={"displayName": "Cross Tenant Access"},
        default_policy={
            "isServiceDefault": False,
            "b2bCollaborationOutbound": {"applications": {"accessType": "allowed", "targets": [{"target": "AllApplications"}]}},
            "b2bCollaborationInbound": {"applications": {"accessType": "blocked"}},
            "b2bDirectConnectOutbound": {"applications": {"accessType": "blocked"}},
            "inboundTrust": {"isMfaAccepted": True, "isCompliantDeviceAccepted": False, "isHybridAzureADJoinedDeviceAccepted": False},
        },
        partners=[
            {
                "tenantId": "11111111-1111-1111-1111-111111111111",
                "isServiceProvider": False,
                "b2bDirectConnectInbound": {"applications": {"accessType": "allowed", "targets": [{"target": "AllApplications"}]}},
                "b2bDirectConnectOutbound": {"applications": {"accessType": "blocked"}},
                "inboundTrust": {"isMfaAccepted": False, "isCompliantDeviceAccepted": False, "isHybridAzureADJoinedDeviceAccepted": False},
            }
        ],
    )

    collector = CrossTenantAccessCollector()
    result = collector.run({"client": client, "top": 100})

    assert result.status == "ok"
    assert result.payload["crossTenantAccessPolicy"]["value"][0]["displayName"] == "Cross Tenant Access"
    default = result.payload["defaultPolicy"]["value"][0]
    assert default["b2b_collaboration_outbound_access"] == "allowed"
    partners = result.payload["partnerConfigurations"]["value"]
    assert partners[0]["tenant_id"] == "11111111-1111-1111-1111-111111111111"
    assert partners[0]["b2b_direct_connect_inbound_access"] == "allowed"
    assert client.calls[-1] == (SYNC_PATH, {"$select": "tenantId,userSyncInbound"})
    assert result.payload["partnerIdentitySynchronization"] == {
        "value": [{"tenant_id": PARTNER, "read_status": "read", "is_sync_allowed": True}],
        "collection_truncated": False,
        "partner_count": 1,
    }


def test_collector_handles_partial_failure_gracefully() -> None:
    client = _FakeClient(
        root={"displayName": "Cross Tenant Access"},
        default_policy={"isServiceDefault": True},
        partners=GraphError("forbidden", status=403, request="/policies/crossTenantAccessPolicy/partners"),
    )

    collector = CrossTenantAccessCollector()
    result = collector.run({"client": client, "top": 100})

    assert result.status == "partial"
    coverage = result.coverage or []
    assert any(row["name"] == "partners" and row["status"] == "failed" for row in coverage)


def test_collector_handles_missing_client() -> None:
    collector = CrossTenantAccessCollector()
    result = collector.run({"client": None, "top": 100})

    assert result.status == "partial"
    assert all(row["status"] == "failed" for row in (result.coverage or []))


def test_r034_partner_null_inbound_trust_stays_inherited() -> None:
    client = _FakeClient(
        root={"displayName": "Cross Tenant Access"},
        default_policy={"inboundTrust": {"isMfaAccepted": True}},
        partners=[
            {
                "tenantId": "11111111-1111-1111-1111-111111111111",
                "b2bDirectConnectInbound": {"applications": {"accessType": "allowed"}},
                "inboundTrust": None,
            }
        ],
    )

    result = CrossTenantAccessCollector().run({"client": client, "top": 100})

    (partner,) = result.payload["partnerConfigurations"]["value"]
    # null means "inherit the default policy", never "not accepted".
    assert partner["inbound_trust_mfa_accepted"] is None
    assert partner["inbound_trust_compliant_device_accepted"] is None
    assert partner["inbound_trust_hybrid_aad_joined_accepted"] is None


@pytest.mark.parametrize(("response", "read_status"), [
    (GraphError("unsafe error detail", status=403), "insufficient_permissions"),
    (GraphError("No resource found", status=404), "resource_not_found"),
    (GraphError("Too many requests", status=429), "throttled"),
    (GraphError("Server error", status=500), "read_failed"),
    (ValueError("Invalid JSON"), "malformed_response"),
    (None, "malformed_response"),
    ([], "malformed_response"),
    ({}, "malformed_response"),
    ({"tenantId": PARTNER, "userSyncInbound": None}, "malformed_response"),
    ({"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": "true"}}, "malformed_response"),
    ({"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": 1}}, "malformed_response"),
    ({"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": None}}, "malformed_response"),
    ({"tenantId": "22222222-2222-2222-2222-222222222222", "userSyncInbound": {"isSyncAllowed": True}}, "malformed_response"),
    ({"userSyncInbound": {"isSyncAllowed": True}}, "malformed_response"),
])
def test_sync_read_preserves_failure_without_inventing_a_boolean(response: Any, read_status: str) -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": PARTNER}], sync={SYNC_PATH: response})
    result = CrossTenantAccessCollector().run({"client": client})
    assert result.status == "ok"
    assert result.payload["partnerIdentitySynchronization"]["value"] == [{"tenant_id": PARTNER, "read_status": read_status}]
    observed = result.coverage[-1]
    assert (observed["status"], observed["error_class"], observed["error"]) == ("partial", read_status, None)
    assert observed["section_scoped"] is True


def test_partner_fanout_is_bounded_and_keeps_partner_inventory() -> None:
    partners = [f"10000000-0000-0000-0000-{number:012d}" for number in range(1, 102)]
    sync = {
        f"/policies/crossTenantAccessPolicy/partners/{partner}/identitySynchronization": {
            "tenantId": partner, "userSyncInbound": {"isSyncAllowed": False},
        }
        for partner in partners
    }
    client = _FakeClient(
        root={}, default_policy={},
        partners=[{"tenantId": partner} for partner in [*reversed(partners), partners[0]]], sync=sync,
    )
    result = CrossTenantAccessCollector().run({"client": client, "top": 1})
    assert result.status == "ok"
    assert len(result.payload["partnerConfigurations"]["value"]) == 102
    read = result.payload["partnerIdentitySynchronization"]
    assert (read["partner_count"], read["collection_truncated"], len(read["value"])) == (101, True, 100)
    assert read["value"][0] == {"tenant_id": "10000000-0000-0000-0000-000000000001", "read_status": "read", "is_sync_allowed": False}
    assert read["value"][-1]["tenant_id"] == "10000000-0000-0000-0000-000000000100"
    assert len(client.calls) == 103
    assert result.coverage[-1]["result_limit"] == 100
    assert result.coverage[-1]["collection_truncated"] is True
    assert result.coverage[-1]["truncation_reason"] == "fanout_limit"


def test_bad_partner_identifier_never_becomes_a_graph_path() -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": "bad%2fpath"}, {"tenantId": PARTNER}])
    result = CrossTenantAccessCollector().run({"client": client})
    assert len(client.calls) == 4
    sync = result.payload["partnerIdentitySynchronization"]
    assert sync["error_class"] == "malformed_partner_list"
    assert sync["value"] == [{"tenant_id": PARTNER, "read_status": "read", "is_sync_allowed": True}]


def test_malformed_partner_page_does_not_prove_an_empty_list() -> None:
    class _MalformedLaterPage(_FakeClient):
        def iter_pages(self, path: str, params: Any) -> Any:
            assert path == "/policies/crossTenantAccessPolicy/partners"
            assert params == {}
            yield {"value": [{"tenantId": PARTNER}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}
            yield {"missingValue": []}

    client = _MalformedLaterPage(root={}, default_policy={}, partners=[])
    result = CrossTenantAccessCollector().run({"client": client})
    assert result.status == "partial"
    assert result.payload["partnerIdentitySynchronization"]["error_class"] == "partner_list_unreadable"
    assert all("identitySynchronization" not in path for path, _ in client.calls)


def test_api_inventory_declares_the_new_read_as_configuration_metadata() -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": PARTNER}])
    result = CrossTenantAccessCollector().run({"client": client})
    recorder = ApiInventoryRecorder("m365", [{"collector": "cross_tenant_access", "required_permissions": ["Policy.Read.All"]}])
    call = recorder.record(result.coverage[-1])
    assert (call["endpoint"], call["method"], call["data_class"], call["required_permissions"]) == (
        "/policies/crossTenantAccessPolicy/partners/{id}/identitySynchronization", "GET", "configuration_policy", ["Policy.Read.All"],
    )
    assert call["content_reads"] is False and call["write_actions"] is False
    event = {"event": "graph.request.started", "details": {
        "method": "GET", "url": "https://graph.microsoft.com/v1.0" + SYNC_PATH, "params": {"$select": "tenantId,userSyncInbound"},
    }}
    ledger = observe_audit_events([event], platform="m365", declared_calls=[call])
    assert ledger["outside_declared"]["graph"] == []
    assert ledger["graph"]["request_attempts"] == 1
    assert ledger["graph"]["content_read_calls"] == []
