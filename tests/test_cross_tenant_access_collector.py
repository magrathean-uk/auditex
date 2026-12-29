from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import rule_statuses

from azure_tenant_audit import cli
from azure_tenant_audit.api_inventory import ApiInventoryRecorder, observe_audit_events
from azure_tenant_audit.collectors.cross_tenant_access import CrossTenantAccessCollector
from azure_tenant_audit.graph import AuthConfig, GraphClient, GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.offline_replay import (
    replay_collector_status,
    replay_coverage_rows,
)

PARTNER = "11111111-1111-1111-1111-111111111111"
ROOT_PATH = "/policies/crossTenantAccessPolicy"
READS = [(ROOT_PATH, {}), (f"{ROOT_PATH}/default", {}), (f"{ROOT_PATH}/partners", {"$expand": "identitySynchronization"})]
CONSENT_RULES = {
    "cross_tenant_access.auto_user_consent_inbound_enabled", "cross_tenant_access.auto_user_consent_outbound_enabled",
}


class _FakeClient:
    def __init__(
        self,
        *,
        root: Any,
        default_policy: Any,
        partners: list[dict[str, Any]] | Exception,
    ) -> None:
        self._root = root
        self._default = default_policy
        self._partners = partners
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
        raise AssertionError(f"unexpected path: {path}")

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.calls.append((path, dict(params or {})))
        if path == "/policies/crossTenantAccessPolicy/partners":
            if isinstance(self._partners, Exception):
                raise self._partners
            return list(self._partners)
        raise AssertionError(f"unexpected path: {path}")


def _access(access: str, *applications: str, users: str = "AllUsers") -> dict[str, Any]:
    return {
        "usersAndGroups": {"accessType": access, "targets": [{"target": users, "targetType": "user"}]},
        "applications": {
            "accessType": access,
            "targets": [{"target": item, "targetType": "application"} for item in applications or ("AllApplications",)],
        },
    }


@pytest.mark.parametrize(("section", "expected"), [
    (_access("blocked"), "blocked"),
    (_access("allowed"), "allowed"),
    (_access("allowed", "app-1"), "scoped"),
    (_access("allowed", users="group-1"), "scoped"),
    (_access("blocked", "app-1", users="group-1"), "scoped"),
    ({**_access("allowed"), "applications": _access("blocked")["applications"]}, "blocked"),
    ({**_access("allowed"), "applications": _access("blocked", "app-1")["applications"]}, "scoped"),
    ({"applications": _access("allowed")["applications"]}, "unknown"),
    ({"applications": {"accessType": "blocked"}}, "unknown"),
    (None, None),
])
def test_access_is_blocked_or_allowed_only_for_everyone_and_every_application(section: Any, expected: str | None) -> None:
    client = _FakeClient(root={}, default_policy={"b2bCollaborationInbound": section}, partners=[])

    default = CrossTenantAccessCollector().run({"client": client}).payload["defaultPolicy"]["value"][0]

    assert default["b2b_collaboration_inbound_access"] == expected
    if expected == "scoped":
        assert default["b2b_collaboration_inbound_access_scope"] == {
            "users_and_groups": {
                "access_type": section["usersAndGroups"]["accessType"],
                "targets": [row["target"] for row in section["usersAndGroups"]["targets"]],
            },
            "applications": {
                "access_type": section["applications"]["accessType"],
                "targets": [row["target"] for row in section["applications"]["targets"]],
            },
        }


def test_collector_returns_root_default_and_partners() -> None:
    client = _FakeClient(
        root={"displayName": "Cross Tenant Access"},
        default_policy={
            "isServiceDefault": False,
            "b2bCollaborationOutbound": _access("allowed"),
            "b2bCollaborationInbound": _access("blocked"),
            "b2bDirectConnectOutbound": _access("blocked"),
            "inboundTrust": {"isMfaAccepted": True, "isCompliantDeviceAccepted": False, "isHybridAzureADJoinedDeviceAccepted": False},
        },
        partners=[
            {
                "tenantId": "11111111-1111-1111-1111-111111111111",
                "isServiceProvider": False,
                "b2bDirectConnectInbound": _access("allowed"),
                "b2bDirectConnectOutbound": _access("blocked"),
                "inboundTrust": {"isMfaAccepted": False, "isCompliantDeviceAccepted": False, "isHybridAzureADJoinedDeviceAccepted": False},
                "identitySynchronization": {
                    "tenantId": PARTNER,
                    "userSyncInbound": {"isSyncAllowed": True},
                    "displayName": "Do not retain",
                },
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
    assert client.calls == READS
    assert "Do not retain" not in str(result.payload)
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


@pytest.mark.parametrize("expansion", [{}, {"identitySynchronization": None}], ids=["absent", "null"])
def test_partner_without_sync_policy_is_a_complete_read(expansion: dict[str, Any]) -> None:
    client = _FakeClient(
        root={}, default_policy={}, partners=[{"tenantId": PARTNER, **expansion}],
    )

    result = CrossTenantAccessCollector().run({"client": client})

    assert result.payload["partnerIdentitySynchronization"] == {
        "value": [{"tenant_id": PARTNER, "read_status": "read", "is_sync_allowed": False}],
        "collection_truncated": False,
        "partner_count": 1,
    }
    assert result.coverage[-1]["status"] == "ok"
    assert client.calls == READS


def test_collector_handles_missing_client() -> None:
    collector = CrossTenantAccessCollector()
    result = collector.run({"client": None, "top": 100})

    assert result.status == "partial"
    assert [(row["name"], row["status"]) for row in result.coverage or []] == [
        ("crossTenantAccessPolicy", "failed"), ("default", "failed"), ("partners", "failed"), ("partnerIdentitySynchronization", "failed"),
    ]


def _replayed_statuses(payload: dict[str, Any], tmp_path: Path) -> dict[str, set[tuple[str, str]]]:
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"cross_tenant_access": payload}), encoding="utf-8")
    cli.run_offline(sample, tmp_path / "out", "acme", "replay")
    return rule_statuses(tmp_path / "out" / "acme-replay")


@pytest.mark.parametrize("reply", [None, [], [{"isServiceDefault": True}], "text", 0, True], ids=repr)
def test_a_policy_reply_that_is_no_object_is_a_failed_read(reply: Any, tmp_path: Path) -> None:
    client = _FakeClient(root=reply, default_policy=reply, partners=[{"tenantId": PARTNER}])

    result = CrossTenantAccessCollector().run({"client": client})

    assert result.status == "partial"
    assert [(row["name"], row["status"], row["error_class"], row["item_count"]) for row in result.coverage or []] == [
        ("crossTenantAccessPolicy", "failed", "malformed_response", 0),
        ("default", "failed", "malformed_response", 0),
        ("partners", "ok", None, 1),
        ("partnerIdentitySynchronization", "ok", None, 1),
    ]
    assert result.payload["defaultPolicy"]["value"] == [] == result.payload["crossTenantAccessPolicy"]["value"]
    assert [row["tenant_id"] for row in result.payload["partnerConfigurations"]["value"]] == [PARTNER]

    rows = replay_coverage_rows("cross_tenant_access", result.payload)
    assert replay_collector_status(rows) == "partial"
    assert [row["error_class"] for row in rows].count("malformed_response") == 2
    statuses = _replayed_statuses(result.payload, tmp_path)
    assert {status for rule in CONSENT_RULES for status, _ in statuses[rule]} == {"not_assessed"}


_TRUST = {
    "isMfaAccepted": "inbound_trust_mfa_accepted",
    "isCompliantDeviceAccepted": "inbound_trust_compliant_device_accepted",
    "isHybridAzureADJoinedDeviceAccepted": "inbound_trust_hybrid_aad_joined_accepted",
}
_CONSENT = {
    "inboundAllowed": "automatic_user_consent_inbound_allowed", "outboundAllowed": "automatic_user_consent_outbound_allowed",
}
_MISSING = object()
_UNREADABLE = [0, 1, "false", "true", "", [], {}]


@pytest.mark.parametrize("value", [_MISSING, None, False, True, *_UNREADABLE], ids=lambda value: "missing" if value is _MISSING else repr(value))
def test_only_a_boolean_flag_is_a_read_flag(value: Any) -> None:
    trust = {} if value is _MISSING else dict.fromkeys(_TRUST, value)
    consent = {} if value is _MISSING else dict.fromkeys(_CONSENT, value)
    client = _FakeClient(
        root={}, partners=[{"tenantId": PARTNER, "inboundTrust": trust}],
        default_policy={"inboundTrust": trust, "automaticUserConsentSettings": consent, "isServiceDefault": trust.get("isMfaAccepted")},
    )

    payload = CrossTenantAccessCollector().run({"client": client}).payload

    (default,), (partner,) = payload["defaultPolicy"]["value"], payload["partnerConfigurations"]["value"]
    read = value if isinstance(value, bool) else None
    for key in ("is_service_default", *_TRUST.values(), *_CONSENT.values()):
        assert default[key] is read
    assert all(partner[key] is read for key in _TRUST.values())
    if value is _MISSING or value is None or read is not None:
        assert "unreadable_trust_flags" not in partner
    else:
        assert partner["unreadable_trust_flags"] == list(_TRUST.values())


@pytest.mark.parametrize("section", ["false", 1, True, [{"isMfaAccepted": True}]], ids=repr)
def test_a_settings_group_that_is_no_object_is_unknown(section: Any, tmp_path: Path) -> None:
    trusted = {"inboundTrust": {"isMfaAccepted": True}, "b2bDirectConnectInbound": _access("allowed")}
    client = _FakeClient(
        root={}, default_policy={**trusted, "automaticUserConsentSettings": section},
        partners=[{**trusted, "tenantId": PARTNER, "inboundTrust": section}],
    )

    payload = CrossTenantAccessCollector().run({"client": client}).payload
    (raw_partner,) = payload["partnerConfigurations"]["value"]
    assert all(raw_partner[key] is None for key in _TRUST.values())
    assert raw_partner["unreadable_trust_flags"] == list(_TRUST.values())

    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run", collector_payloads={"cross_tenant_access": payload})
    (partner,) = snapshot["cross_tenant_partner_objects"]["records"]
    # The default accepts MFA, but the partner sets its own trust, which nobody could read. An unknown flag has no key.
    assert "inbound_trust_mfa_accepted" not in partner
    (default,) = snapshot["cross_tenant_default_objects"]["records"]
    assert default["inbound_trust_mfa_accepted"] is True and not [key for key in default if key.startswith("automatic_user_consent")]
    assert "inbound_trust_mfa_accepted" not in (partner.get("inherited_from_default") or [])
    statuses = _replayed_statuses(payload, tmp_path)
    assert statuses["cross_tenant_access.partner_inbound_no_mfa"] == {("not_assessed", "partner_mfa_trust_not_read")}
    assert {row for rule in CONSENT_RULES for row in statuses[rule]} == {("not_assessed", "automatic_user_consent_not_read")}


@pytest.mark.parametrize(("inbound", "outbound"), [(False, True), (True, False), (False, None), (None, True)])
def test_each_automatic_consent_rule_follows_its_own_flag(inbound: Any, outbound: Any, tmp_path: Path) -> None:
    client = _FakeClient(
        root={}, partners=[], default_policy={"automaticUserConsentSettings": {"inboundAllowed": inbound, "outboundAllowed": outbound}},
    )

    statuses = _replayed_statuses(CrossTenantAccessCollector().run({"client": client}).payload, tmp_path)

    expected = {False: "pass", True: "fail", None: "not_assessed"}
    for direction, value in (("inbound", inbound), ("outbound", outbound)):
        rows = statuses[f"cross_tenant_access.auto_user_consent_{direction}_enabled"]
        assert {status for status, _ in rows} == {expected[value]}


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


def test_partner_can_override_one_flag_and_inherit_another_while_one_is_unreadable() -> None:
    client = _FakeClient(
        root={},
        default_policy={"inboundTrust": dict.fromkeys(_TRUST, True)},
        partners=[{"tenantId": PARTNER, "inboundTrust": {"isMfaAccepted": "true", "isCompliantDeviceAccepted": False}}],
    )
    payload = CrossTenantAccessCollector().run({"client": client}).payload
    (raw_partner,) = payload["partnerConfigurations"]["value"]
    assert raw_partner["unreadable_trust_flags"] == ["inbound_trust_mfa_accepted"]
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run", collector_payloads={"cross_tenant_access": payload})
    (partner,) = snapshot["cross_tenant_partner_objects"]["records"]
    assert "inbound_trust_mfa_accepted" not in partner
    assert partner["inbound_trust_compliant_device_accepted"] is False
    assert partner["inbound_trust_hybrid_aad_joined_accepted"] is True
    assert partner["inherited_from_default"] == ["inbound_trust_hybrid_aad_joined_accepted"]


@pytest.mark.parametrize("response", [
    [], False, {}, {"error": {"code": "Forbidden"}},
    {"tenantId": PARTNER},
    {"tenantId": PARTNER, "userSyncInbound": None},
    {"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": "true"}},
    {"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": 1}},
    {"tenantId": PARTNER, "userSyncInbound": {"isSyncAllowed": None}},
    {"tenantId": "22222222-2222-2222-2222-222222222222", "userSyncInbound": {"isSyncAllowed": True}},
    {"userSyncInbound": {"isSyncAllowed": True}},
])
def test_malformed_expansion_does_not_prove_sync_is_disabled(response: Any) -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": PARTNER, "identitySynchronization": response}])
    result = CrossTenantAccessCollector().run({"client": client})
    assert result.status == "ok"
    assert result.payload["partnerIdentitySynchronization"]["value"] == [{"tenant_id": PARTNER, "read_status": "malformed_response"}]
    observed = result.coverage[-1]
    assert (observed["status"], observed["error_class"], observed["error"]) == ("partial", "malformed_response", None)
    assert observed["section_scoped"] is True


def test_expansion_reads_more_than_100_partners_without_a_fanout() -> None:
    partners = [{"tenantId": f"10000000-0000-0000-0000-{number:012d}"} for number in range(101, 0, -1)]
    client = _FakeClient(root={}, default_policy={}, partners=partners)
    result = CrossTenantAccessCollector().run({"client": client, "top": 1})
    assert result.status == "ok"
    assert len(result.payload["partnerConfigurations"]["value"]) == 101
    read = result.payload["partnerIdentitySynchronization"]
    assert (read["partner_count"], read["collection_truncated"], len(read["value"])) == (101, False, 101)
    assert read["value"][0] == {"tenant_id": "10000000-0000-0000-0000-000000000001", "read_status": "read", "is_sync_allowed": False}
    assert read["value"][-1] == {"tenant_id": "10000000-0000-0000-0000-000000000101", "read_status": "read", "is_sync_allowed": False}
    assert len(client.calls) == 3
    assert result.coverage[-1]["status"] == "ok"


def test_bad_partner_identifier_never_becomes_a_graph_path() -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": "bad%2fpath"}, {"tenantId": PARTNER}])
    result = CrossTenantAccessCollector().run({"client": client})
    assert len(client.calls) == 3
    sync = result.payload["partnerIdentitySynchronization"]
    assert sync["error_class"] == "malformed_partner_list"
    assert sync["value"] == [{"tenant_id": PARTNER, "read_status": "read", "is_sync_allowed": False}]


def test_malformed_partner_page_does_not_prove_an_empty_list() -> None:
    class _MalformedLaterPage(_FakeClient):
        def iter_pages(self, path: str, params: Any) -> Any:
            assert path == "/policies/crossTenantAccessPolicy/partners"
            assert params == {"$expand": "identitySynchronization"}
            yield {"value": [{"tenantId": PARTNER}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}
            yield {"missingValue": []}

    client = _MalformedLaterPage(root={}, default_policy={}, partners=[])
    result = CrossTenantAccessCollector().run({"client": client})
    assert result.status == "partial"
    assert result.payload["partnerIdentitySynchronization"]["error_class"] == "partner_list_unreadable"
    assert result.payload["partnerIdentitySynchronization"]["value"] == []


@pytest.mark.parametrize("max_pages", [None, 1], ids=["complete", "cut"])
def test_expanded_partner_list_uses_existing_paging(max_pages: int | None, monkeypatch: pytest.MonkeyPatch) -> None:
    client = GraphClient(AuthConfig(tenant_id="tenant-1", client_id="client-1"), max_pages=max_pages)
    next_link = "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners?$skiptoken=next"
    calls = []

    def get_json(path: str, params: Any = None, *, full_url: bool = False) -> dict[str, Any]:
        calls.append((path, params, full_url))
        if not full_url:
            return {}
        if path == "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners":
            return {"value": [{"tenantId": PARTNER}], "@odata.nextLink": next_link}
        assert path == next_link
        return {"value": [{"tenantId": "22222222-2222-2222-2222-222222222222", "identitySynchronization": None}]}

    monkeypatch.setattr(client, "get_json", get_json)
    result = CrossTenantAccessCollector().run({"client": client})
    assert calls[2] == (
        "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners", {"$expand": "identitySynchronization"}, True,
    )
    sync = result.payload["partnerIdentitySynchronization"]
    if max_pages == 1:
        assert calls[3:] == []
        assert result.status == "partial"
        assert result.coverage[-2]["error_class"] == "incomplete_evidence"
        assert sync["error_class"] == "partner_list_unreadable" and sync["value"] == []
    else:
        assert calls[3:] == [(next_link, None, True)]
        assert result.status == "ok"
        assert sync == {"value": [
            {"tenant_id": PARTNER, "read_status": "read", "is_sync_allowed": False},
            {"tenant_id": "22222222-2222-2222-2222-222222222222", "read_status": "read", "is_sync_allowed": False},
        ], "partner_count": 2, "collection_truncated": False}


def test_api_inventory_declares_the_new_read_as_configuration_metadata() -> None:
    client = _FakeClient(root={}, default_policy={}, partners=[{"tenantId": PARTNER}])
    result = CrossTenantAccessCollector().run({"client": client})
    recorder = ApiInventoryRecorder("m365", [{"collector": "cross_tenant_access", "required_permissions": ["Policy.Read.All"]}])
    recorder.record_many(result.coverage)
    call, = [call for call in recorder.observed_calls() if call["endpoint"].endswith("/partners")]
    assert len(recorder.observed_calls()) == 3
    assert (call["endpoint"], call["method"], call["data_class"], call["required_permissions"]) == (
        "/policies/crossTenantAccessPolicy/partners", "GET", "configuration_policy", ["Policy.Read.All"],
    )
    assert call["content_reads"] is False and call["write_actions"] is False
    event = {"event": "graph.request.started", "details": {
        "method": "GET", "url": "https://graph.microsoft.com/v1.0/policies/crossTenantAccessPolicy/partners",
        "params": {"$expand": "identitySynchronization"},
    }}
    ledger = observe_audit_events([event], platform="m365", declared_calls=[call])
    assert ledger["outside_declared"]["graph"] == []
    assert ledger["graph"]["request_attempts"] == 1
    assert ledger["graph"]["content_read_calls"] == []
