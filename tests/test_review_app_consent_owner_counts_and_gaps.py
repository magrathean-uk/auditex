"""App-consent evidence: owner counts are exact only from complete owner reads, and two cut fan-out reads of the
same list stay two distinct collection gaps."""
from __future__ import annotations

from typing import Any

import pytest
from graph_fakes import FakeGraph

from azure_tenant_audit.collectors.app_consent import AppConsentCollector
from azure_tenant_audit.graph import GRAPH_ROOT, GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot

SPS = [
    {"id": "sp-1", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "One", "accountEnabled": True},
    {"id": "sp-2", "appId": "00000002-0000-0ff1-ce00-000000000000", "displayName": "Two", "accountEnabled": True},
]
GRANTS = [
    {"id": "g-1", "clientId": "sp-1", "resourceId": "sp-1", "scope": "User.Read"},
    {"id": "g-2", "clientId": "sp-2", "resourceId": "sp-2", "scope": "User.Read"},
]


class _CutPages(FakeGraph):
    """Each ``paged`` fan-out item answers its first page with ``first`` rows and a next link whose page fails."""

    def __init__(self, paged: dict[str, list[dict[str, Any]]], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.paged = paged

    def get_batch(self, requests):
        out = super().get_batch(requests)
        for request, item in zip(requests, out, strict=True):
            if request["path"] in self.paged:
                next_link = f"{GRAPH_ROOT}/synthetic-next{request['path']}?$skiptoken=1"
                item.update(status=200, body={"value": list(self.paged[request["path"]]), "@odata.nextLink": next_link})
        return out

    def iter_items(self, path, params=None, result_limit=None):
        if path.startswith(f"{GRAPH_ROOT}/synthetic-next"):
            def failing():
                raise GraphError("Service unavailable", status=503, request=path)
                yield  # pragma: no cover
            return failing()
        return super().iter_items(path, params=params, result_limit=result_limit)


def _snapshot(fake: FakeGraph) -> dict[str, Any]:
    result = AppConsentCollector().run({"client": fake, "top": None})
    return build_normalized_snapshot(
        tenant_name="lab", run_id="run", collector_payloads={"app_consent": result.payload},
        coverage_rows=result.coverage,
    )


def _owner_counts(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {row["service_principal_id"]: row.get("owner_count") for row in snapshot["application_consents"]["records"]
            if row.get("source_name") == "oauth2PermissionGrants"}


def test_a_cut_owner_read_has_no_exact_owner_count() -> None:
    fake = _CutPages(
        {"/servicePrincipals/sp-1/owners": [], "/servicePrincipals/sp-2/owners": [{"id": "owner-1"}]},
        lists={"/servicePrincipals": SPS, "/oauth2PermissionGrants": GRANTS},
    )
    assert _owner_counts(_snapshot(fake)) == {"sp-1": None, "sp-2": None}


def test_a_complete_owner_read_keeps_its_exact_owner_count() -> None:
    fake = FakeGraph(lists={"/servicePrincipals": SPS, "/oauth2PermissionGrants": GRANTS,
                            "/servicePrincipals/sp-1/owners": [], "/servicePrincipals/sp-2/owners": [{"id": "owner-1"}]})
    assert _owner_counts(_snapshot(fake)) == {"sp-1": 0, "sp-2": 1}


@pytest.mark.parametrize(("wrappers", "expected"), [
    ([], None),
    ([{}], None),
    ([{"owners": None}], None),
    ([{"owners": 2}], None),
    ([{"owners": [None]}], None),
    ([{"owners": [{"displayName": "Missing ID"}]}], None),
    ([{"owners": [], "collection_truncated": True}], None),
    ([{"owners": [], "collection_truncated": "false"}], None),
    ([{"owners": []}], 0),
    ([{"owners": []}, {"owners": None}], None),
    ([{"owners": []}, {"owners": [{"id": "owner-1"}]}], None),
    ([{"owners": [{"id": "owner-1"}]}, {"owners": [{"id": "owner-2"}]}], None),
    ([{"owners": [{"id": "owner-1"}, {"id": "owner-2"}]},
      {"owners": [{"id": "OWNER-2"}, {"id": "owner-1"}, {"id": "OWNER-1"}]}], 2),
])
def test_replay_counts_owners_only_when_complete_wrappers_agree(wrappers: list[dict[str, Any]], expected: int | None) -> None:
    for ordered_wrappers in (wrappers, wrappers[::-1]):
        snapshot = build_normalized_snapshot(
            tenant_name="lab", run_id="run", collector_payloads={"app_consent": {
                "servicePrincipals": {"value": SPS},
                "oauth2PermissionGrants": {"value": GRANTS[:1]},
                "servicePrincipalOwners": {"value": [
                    {"servicePrincipalId": "sp-1", **wrapper} for wrapper in ordered_wrappers
                ]},
            }},
        )
        (grant,) = snapshot["application_consents"]["records"]
        if expected is None:
            assert "owner_count" not in grant
        else:
            assert grant["owner_count"] == expected


def test_two_cut_assignment_reads_are_two_distinct_collection_gaps() -> None:
    fake = _CutPages(
        {"/servicePrincipals/sp-1/appRoleAssignedTo": [{"id": "a-1"}],
         "/servicePrincipals/sp-2/appRoleAssignedTo": [{"id": "a-2"}]},
        lists={"/servicePrincipals": SPS, "/oauth2PermissionGrants": GRANTS},
    )
    gaps = [row for row in _snapshot(fake)["collection_gaps"]["records"]
            if row["source"] == "app_consent.servicePrincipalAppRoleAssignments"]
    assert sorted(row["endpoint"] for row in gaps) == [
        "/servicePrincipals/sp-1/appRoleAssignedTo", "/servicePrincipals/sp-2/appRoleAssignedTo"]
    assert len({row["id"] for row in gaps}) == 2
    assert len({row["key"] for row in gaps}) == 2


class _MalformedOwners(FakeGraph):
    """The sp-1 owner read answers HTTP 200 with a body that carries no owner list."""

    def __init__(self, body: dict[str, Any], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.body = body

    def get_batch(self, requests):
        out = super().get_batch(requests)
        for request, item in zip(requests, out, strict=True):
            if request["path"] == "/servicePrincipals/sp-1/owners":
                item.update(status=200, body=dict(self.body))
        return out


def test_a_200_owner_answer_without_a_value_list_is_a_failed_read_not_zero_owners() -> None:
    for body in ({}, {"value": None}):
        fake = _MalformedOwners(body, lists={"/servicePrincipals": SPS, "/oauth2PermissionGrants": GRANTS,
                                             "/servicePrincipals/sp-2/owners": [{"id": "owner-1"}]})
        result = AppConsentCollector().run({"client": fake, "top": None})
        owner_rows = {row["endpoint"]: row for row in result.coverage if row.get("name") == "servicePrincipalOwners"}
        assert owner_rows["/servicePrincipals/sp-1/owners"]["status"] == "failed", body
        assert owner_rows["/servicePrincipals/sp-1/owners"]["error_class"] == "incomplete_evidence", body
        assert owner_rows["/servicePrincipals/sp-2/owners"]["status"] == "ok", body
        snapshot = build_normalized_snapshot(
            tenant_name="lab", run_id="run", collector_payloads={"app_consent": result.payload},
            coverage_rows=result.coverage,
        )
        assert _owner_counts(snapshot) == {"sp-1": None, "sp-2": 1}, body


class _NoBatchNoOwnerList(FakeGraph):
    """Without a batch answer the collector reads each relationship alone; the sp-1 owner read yields no list."""

    def get_batch(self, requests):
        raise GraphError("Batch unavailable", status=503, request="/$batch")

    def get_all(self, path, params=None):
        if path == "/servicePrincipals/sp-1/owners":
            self.calls.append("all " + path)
            return None
        return super().get_all(path, params=params)


def test_a_single_owner_read_without_a_list_is_a_failed_read_not_zero_owners() -> None:
    fake = _NoBatchNoOwnerList(lists={"/servicePrincipals": SPS, "/oauth2PermissionGrants": GRANTS,
                                      "/servicePrincipals/sp-2/owners": [{"id": "owner-1"}]})
    result = AppConsentCollector().run({"client": fake, "top": None})
    owner_rows = {row["endpoint"]: row for row in result.coverage if row.get("name") == "servicePrincipalOwners"}
    assert owner_rows["/servicePrincipals/sp-1/owners"]["status"] == "failed"
    assert owner_rows["/servicePrincipals/sp-1/owners"]["error_class"] == "incomplete_evidence"
    snapshot = build_normalized_snapshot(
        tenant_name="lab", run_id="run", collector_payloads={"app_consent": result.payload},
        coverage_rows=result.coverage,
    )
    assert _owner_counts(snapshot) == {"sp-1": None, "sp-2": 1}
