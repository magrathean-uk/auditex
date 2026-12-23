from __future__ import annotations

import time
from typing import Any

from ..chunk_reader import iter_endpoint_records
from ..collection_gaps import (
    REASON_FANOUT_LIMIT,
    REASON_INPUT_LIMITED,
    fanout_gap_row,
    section_total,
    section_was_cut,
)
from ..graph import GraphClient
from ._endpoint_reads import list_coverage_row, read_endpoints
from .base import (
    Collector,
    CollectorResult,
    _classify_graph_error,
    _InvalidCollectionPage,
    _validated_collection,
    run_graph_endpoints,
)

_MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
# Owner reads per run, one request per service principal, sent through $batch. The principals that hold a grant come first.
_SERVICE_PRINCIPAL_FANOUT_LIMIT = 1000
_RELATIONSHIP_BATCH_SIZE = 100


# Resource identifiers from ScubaGear's RiskyAppPermissions.json, revision 2446ad72.
RISKY_RESOURCE_APP_IDS = (
    "00000003-0000-0000-c000-000000000000",
    "00000002-0000-0ff1-ce00-000000000000",
    "00000003-0000-0ff1-ce00-000000000000",
    "c5393580-f805-4401-95e8-94b7a6ef2fc2",
    "00000009-0000-0000-c000-000000000000",
    "00000007-0000-0000-c000-000000000000",
    "475226c6-020e-4fb2-8a90-7a972cbfc1d4",
    "7df0a125-d3be-4c96-aa54-591f83ff541c",
)


def _classification_fanout(client: GraphClient) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, str]]:
    """The permission classifications of the risky resources, their coverage, and the app role names by role id."""
    name = "delegatedPermissionClassifications"
    start = time.perf_counter()
    lookup_row = {
        "collector": "app_consent", "type": "graph", "name": name,
        "endpoint": "/servicePrincipals", "api_version": "v1.0",
        "status": "ok", "item_count": 0, "error_class": None, "error": None,
    }
    inputs: dict[str, Any] = {}
    try:
        inputs["value"] = _validated_collection(client, "/servicePrincipals", {
            "$filter": " or ".join(f"appId eq '{app_id}'" for app_id in RISKY_RESOURCE_APP_IDS),
            "$select": "id,appId,displayName,appRoles",
        })
        lookup_row["item_count"] = len(inputs["value"])
    except Exception as exc:  # noqa: BLE001
        error_class, error = (
            ("incomplete_evidence", str(exc)) if isinstance(exc, _InvalidCollectionPage) else _classify_graph_error(exc)
        )
        lookup_row.update(status="failed", error_class=error_class, error=error)
    lookup_row["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
    coverage = [lookup_row]
    resources = inputs.get("value")
    invalid = not isinstance(resources, list)
    resources = resources if isinstance(resources, list) else []
    total = section_total(inputs, resources)
    input_cut = section_was_cut(inputs)
    invalid |= any(
        not isinstance(resource, dict) or not isinstance(resource.get("id"), str) or not resource["id"]
        or resource.get("appId") not in RISKY_RESOURCE_APP_IDS for resource in resources
    )
    ids = [resource.get("id") for resource in resources if isinstance(resource, dict) and isinstance(resource.get("id"), str)]
    app_ids = [resource.get("appId") for resource in resources if isinstance(resource, dict) and isinstance(resource.get("appId"), str)]
    invalid |= len(ids) != len(set(ids)) or len(app_ids) != len(set(app_ids))
    incomplete = coverage[0]["status"] != "ok" or invalid or input_cut or total != len(resources)
    rows: list[dict[str, Any]] = []
    if not incomplete:
        for resource in resources[:len(RISKY_RESOURCE_APP_IDS)]:
            sp_id = resource["id"]
            endpoint = f"/servicePrincipals/{sp_id}/delegatedPermissionClassifications"
            start = time.perf_counter()
            row = {
                "collector": "app_consent", "type": "graph", "name": name,
                "endpoint": endpoint, "api_version": "v1.0", "service_principal_id": sp_id,
                "status": "ok", "item_count": 0, "error_class": None, "error": None,
            }
            try:
                classifications = _validated_collection(client, endpoint, {"$select": "id,permissionId,permissionName,classification"})
                rows.append({
                    "servicePrincipalId": sp_id, "appId": resource["appId"], "displayName": resource.get("displayName"),
                    "classifications": [
                        {key: item[key] for key in ("id", "permissionId", "permissionName", "classification") if key in item}
                        for item in classifications
                    ],
                })
                row["item_count"] = len(classifications)
            except Exception as exc:  # noqa: BLE001
                error_class, error = (
                    ("incomplete_evidence", str(exc)) if isinstance(exc, _InvalidCollectionPage) else _classify_graph_error(exc)
                )
                row.update(status="failed", error_class=error_class, error=error)
            row["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
            coverage.append(row)
    capped = total > len(RISKY_RESOURCE_APP_IDS)
    partial = incomplete or capped or any(row["status"] != "ok" for row in coverage)
    summary = {
        "collector": "app_consent", "type": "derived", "name": name,
        "status": "partial" if partial else "ok", "item_count": 0,
        "rows_collected": len(rows), "duration_ms": 0,
        "error_class": "incomplete_evidence" if partial else None,
        "error": "Delegated permission classifications are incomplete." if partial else None,
        "input_complete": not incomplete, "fanout_limit": len(RISKY_RESOURCE_APP_IDS),
        "fanout_total": total, "fanout_complete": not partial,
    }
    if capped:
        summary.update(fanout_gap_row("app_consent", name, total=total, expanded=len(rows),
                                      limit=len(RISKY_RESOURCE_APP_IDS), scope="Risky resource service principals"))
    elif input_cut:
        summary.update(collection_truncated=True, truncation_reason=REASON_INPUT_LIMITED)
    coverage.append(summary)
    section = {"status": summary["status"], "item_count": len(rows), "fanout": summary.copy()}
    if rows or not partial:
        section["value"] = rows
    if partial:
        section["error"] = summary["error"]
    role_names = {
        str(role.get("id") or "").lower(): role["value"]
        for resource in resources if isinstance(resource, dict)
        if isinstance(resource.get("appRoles"), list)
        for role in resource["appRoles"] if isinstance(role, dict) and isinstance(role.get("value"), str)
    }
    return section, coverage, role_names


class AppConsentCollector(Collector):
    name = "app_consent"
    description = "Enterprise application consent, service principal ownership, and app role assignments."
    required_permissions = [
        "Directory.Read.All",
        "DelegatedPermissionGrant.Read.All",
        "Application.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        top = context.get("top")
        page_size = context.get("page_size")
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            {
                "servicePrincipals": {
                    "endpoint": "/servicePrincipals",
                    "params": {
                        "$select": "id,displayName,appId,servicePrincipalType,appOwnerOrganizationId,verifiedPublisher,accountEnabled",
                    },
                },
                "oauth2PermissionGrants": {
                    "endpoint": "/oauth2PermissionGrants",
                    "params": {
                        "$select": "id,clientId,resourceId,scope,consentType,principalId",
                    },
                },
            },
            top=top,
            page_size=page_size,
            chunk_writer=context.get("chunk_writer"),
            log_event=context.get("audit_logger"),
        )

        classifications, classification_coverage, role_names = _classification_fanout(client)

        # The application permissions granted on a resource are read from the resource (appRoleAssignedTo), so each
        # resource with risky permissions is read, wherever Graph lists it. Owners are read for the principals.
        section = payload.get("servicePrincipals", {})
        input_issues: list[dict[str, Any]] = []
        input_count = 0
        principals: dict[str, dict[str, Any]] = {}
        for item in iter_endpoint_records(section, context.get("run_dir"), issues=input_issues):
            input_count += 1
            sp_id = item.get("id")
            if isinstance(sp_id, str) and sp_id:
                principals.setdefault(sp_id, {"displayName": item.get("displayName"), "appId": str(item.get("appId") or "").lower()})
        graph_found = any(item["appId"] == _MICROSOFT_GRAPH_APP_ID for item in principals.values())
        # Count/missing-file failures can occur at iterator exhaustion. Schedule only after that validation.
        if input_issues:
            principals = {}
        resource_ids = [sp_id for sp_id, item in principals.items() if item["appId"] in RISKY_RESOURCE_APP_IDS]
        assignment_rows, assignment_coverage = self._read_relationships(
            client, principals, resource_ids, "servicePrincipalAppRoleAssignments", "appRoleAssignedTo", "assignments"
        )
        coverage.extend(assignment_coverage)
        holders: set[str] = {
            str(grant.get("clientId"))
            for grant in iter_endpoint_records(payload.get("oauth2PermissionGrants", {}), context.get("run_dir"), issues=[])
        }
        for entry in assignment_rows:
            for assignment in entry["assignments"]:
                if not isinstance(assignment, dict):
                    continue
                holders.add(str(assignment.get("principalId")))
                role_name = role_names.get(str(assignment.get("appRoleId") or "").lower())
                if role_name and not assignment.get("appRoleValue"):
                    assignment["appRoleValue"] = role_name
        owner_ids = sorted(principals, key=lambda sp_id: sp_id not in holders)[:_SERVICE_PRINCIPAL_FANOUT_LIMIT]
        owner_rows, owner_coverage = self._read_relationships(
            client, principals, owner_ids, "servicePrincipalOwners", "owners", "owners"
        )
        coverage.extend(owner_coverage)

        omitted = max(input_count - len(owner_ids), 0)
        input_failed = bool(section.get("error")) if isinstance(section, dict) else True
        input_limited = section_was_cut(section)
        failed_operations = sum(1 for row in coverage if row.get("name") in {"servicePrincipalOwners", "servicePrincipalAppRoleAssignments"} and row.get("status") != "ok")
        limited = bool(omitted or input_limited)
        incomplete = bool(input_issues or input_failed or failed_operations)
        fanout = {
            "fanout_scope": "role_grants_of_risky_resources_and_service_principal_owners",
            "fanout_limit": _SERVICE_PRINCIPAL_FANOUT_LIMIT,
            "input_record_count": input_count,
            "input_complete": not (input_issues or input_failed or input_limited),
            "input_issues": input_issues,
            "input_collection_limited": input_limited,
            "fanout_target_count": len(owner_ids),
            "role_grant_resource_count": len(resource_ids),
            "fanout_omitted_count": omitted,
            "microsoft_graph_found": graph_found,
            "requested_operation_count": len(resource_ids) + len(owner_ids),
            "failed_operation_count": failed_operations,
            "collection_truncated": limited,
            "fanout_complete": not (limited or incomplete),
        }
        coverage.append({
            "collector": self.name, "type": "derived", "name": "servicePrincipalFanout",
            "status": "partial" if limited or incomplete else "ok", "item_count": 0,
            # The objects this fan-out expanded, so the gap reads "1000 rows", not "0 rows".
            "rows_collected": len(owner_ids),
            "error_class": "incomplete_evidence" if incomplete else "collection_limit" if limited else None,
            "error": "Service-principal fan-out inputs or relationships are incomplete." if incomplete else
                     "Service-principal owners or role grants were not read for every principal." if limited else None,
            "truncation_reason": (REASON_FANOUT_LIMIT if omitted else REASON_INPUT_LIMITED) if limited else None,
            **fanout,
        })
        payload["servicePrincipalOwners"] = {"value": owner_rows, "fanout": fanout, "collection_truncated": limited}
        payload["servicePrincipalAppRoleAssignments"] = {"value": assignment_rows, "fanout": fanout, "collection_truncated": input_limited}
        payload["delegatedPermissionClassifications"] = classifications
        coverage.extend(classification_coverage)
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = any(item.get("status") != "ok" for item in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="App consent collector partially completed" if partial else "",
            coverage=coverage,
        )

    def _read_relationships(
        self, client: GraphClient, principals: dict[str, dict[str, Any]], sp_ids: list[str],
        name: str, relation: str, property_name: str,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """One relationship list per service principal, with one coverage row for each read."""
        started = time.perf_counter()
        endpoints = [f"/servicePrincipals/{sp_id}/{relation}" for sp_id in sp_ids]
        rows: list[dict[str, Any]] = []
        coverage: list[dict[str, Any]] = []
        results = read_endpoints(client, endpoints, rows=True, batch_size=_RELATIONSHIP_BATCH_SIZE)
        for sp_id, endpoint, result in zip(sp_ids, endpoints, results, strict=True):
            if result.rows is not None:
                entry = {"servicePrincipalId": sp_id, "displayName": principals[sp_id]["displayName"], property_name: result.rows}
                if result.later_page_failed:
                    entry["collection_truncated"] = True
                rows.append(entry)
            coverage.append(list_coverage_row(self.name, name, endpoint, result, started, service_principal_id=sp_id))
        return rows, coverage
