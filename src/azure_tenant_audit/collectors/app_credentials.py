"""Collector for application & service principal credential hygiene.

Captures secrets, certificates, redirect URIs, federated identity credentials,
owner counts, and sign-in audience for each Microsoft Entra application and
service principal. The findings layer flags expiring credentials, insecure
redirects, multi-tenant audience drift, and orphaned ownership.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlparse

from ..graph import GraphClient
from ._endpoint_reads import STATUS_OK, ObjectRead, read_endpoints
from .base import (
    Collector,
    CollectorResult,
    context_limit,
    run_graph_endpoints,
    section_failure,
)

# Beta-only report (AuditLog.Read.All). Gated: when it is unavailable the
# dormant-credential rule stays inert (signin_data_available=False).
SERVICE_PRINCIPAL_SIGNIN_ACTIVITY_PATH = "/reports/servicePrincipalSignInActivities"
SIGNIN_ACTIVITY_SECTION = "servicePrincipalSignInActivities"
_SIGNIN_ACTIVITY_KEYS = (
    "lastSignInActivity",
    "delegatedClientSignInActivity",
    "delegatedResourceSignInActivity",
    "applicationAuthenticationClientSignInActivity",
    "applicationAuthenticationResourceSignInActivity",
)


_APPLICATION_SELECT = (
    "id,displayName,appId,createdDateTime,signInAudience,publisherDomain,"
    "passwordCredentials,keyCredentials,web,publicClient,spa,requiredResourceAccess"
)
_SERVICE_PRINCIPAL_SELECT = (
    "id,displayName,appId,servicePrincipalType,publisherName,signInAudience,"
    "passwordCredentials,keyCredentials,replyUrls,accountEnabled,homepage,appOwnerOrganizationId,tags"
)


# What a raw section says about its own read, so that a replay sees the same gap as the live run.
_READ_MARKERS = (
    "error",
    "error_class",
    "result_limit",
    "collection_limit_reached",
    "collection_truncated",
    "truncation_reason",
    "bounded_sample",
)


def _read_markers(section: dict[str, Any]) -> dict[str, Any]:
    return {name: section[name] for name in _READ_MARKERS if name in section}


def _rows(section: dict[str, Any]) -> list[dict[str, Any]]:
    value = section.get("value")
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


class AppCredentialsCollector(Collector):
    name = "app_credentials"
    description = (
        "Application and service principal credential hygiene: secret/cert expiry, "
        "redirect URIs, federated identity credentials, owners, and audience drift."
    )
    required_permissions = [
        "Application.Read.All",
        "Directory.Read.All",
        "AuditLog.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient | None = context.get("client")
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = context.get("audit_logger")
        sections, coverage = run_graph_endpoints(
            self.name,
            client,  # type: ignore[arg-type]  # without a client every read below is a recorded failure
            {
                "applications": {
                    "endpoint": "/applications",
                    "params": {"$select": _APPLICATION_SELECT},
                    "max_top": 999,
                    "inline": True,
                },
                "servicePrincipals": {
                    "endpoint": "/servicePrincipals",
                    "params": {"$select": _SERVICE_PRINCIPAL_SELECT},
                    "max_top": 999,
                    "inline": True,
                },
                SIGNIN_ACTIVITY_SECTION: {
                    "endpoint": SERVICE_PRINCIPAL_SIGNIN_ACTIVITY_PATH,
                    "api_version": "beta",
                    "params": {},
                    "apply_top": False,
                    "inline": True,
                },
            },
            top=context_limit(context),
            page_size=context.get("page_size"),
            log_event=log_event,
        )
        applications = _rows(sections["applications"])
        service_principals = _rows(sections["servicePrincipals"])

        signin_section = sections[SIGNIN_ACTIVITY_SECTION]
        signin_row = next(row for row in coverage if row["name"] == SIGNIN_ACTIVITY_SECTION)
        # A list that stopped early leaves out the sign-ins of the apps past the cut, and an app without a sign-in is
        # reported as dormant: only the whole list may be used.
        signin_data_available = signin_row["status"] == "ok" and not signin_section.get("bounded_sample")
        if signin_row["status"] == "failed":
            signin_row["capability_gated"] = True
        if not signin_data_available:
            signin_row["coverage_note"] = (
                "Service principal sign-in activity (Graph beta, AuditLog.Read.All) was not read in full; "
                "dormant-application findings are not evaluated."
            )
        last_signin_by_app = _last_signin_by_app_id(_rows(signin_section)) if signin_data_available else {}

        # Per-object reads: each failure is counted on an aggregated fan-out row (R032), so a throttled or refused
        # owner or federated-credential read is a recorded gap, never an 'ok' collector with an empty answer.
        fanout_rows: list[dict[str, Any]] = []

        def fan_out(name: str, path: str, objects: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
            """The rows of one per-object list by object id; an object whose read failed has no entry."""
            started = time.perf_counter()
            ids = list(dict.fromkeys(str(item["id"]) for item in objects if item.get("id")))
            endpoints = [path.replace("{id}", quote(object_id, safe="")) for object_id in ids]
            reads = read_endpoints(client, endpoints, rows=True, top=None)
            if reads:
                fanout_rows.append(self._fanout_row(name, path.partition("?")[0], reads, started))
            return {
                object_id: read.rows
                for object_id, read in zip(ids, reads, strict=True)
                if read.status == STATUS_OK and read.rows is not None
            }

        application_owners = fan_out("applicationOwners", "/applications/{id}/owners?$select=id", applications)
        federated = fan_out(
            "applicationFederatedCredentials", "/applications/{id}/federatedIdentityCredentials", applications
        )
        service_principal_owners = fan_out(
            "servicePrincipalOwners", "/servicePrincipals/{id}/owners?$select=id", service_principals
        )

        application_records: list[dict[str, Any]] = []
        for app in applications:
            normalized = self._normalize_application(app)
            normalized.update(_owner_fields(application_owners.get(str(app.get("id")))))
            # None, not [], when the read failed: 'none configured' must not stand for 'not read'.
            normalized["federated_credentials"] = _federated_credentials(federated.get(str(app.get("id"))))
            normalized["signin_data_available"] = signin_data_available
            if signin_data_available:
                normalized["last_signin_at"] = last_signin_by_app.get(str(app.get("appId") or "").lower())
            application_records.append(normalized)

        service_principal_records: list[dict[str, Any]] = []
        for sp in service_principals:
            normalized = self._normalize_service_principal(sp)
            normalized.update(_owner_fields(service_principal_owners.get(str(sp.get("id")))))
            service_principal_records.append(normalized)

        payload: dict[str, Any] = {
            "applicationCredentials": {"value": application_records, **_read_markers(sections["applications"])},
            "servicePrincipalCredentials": {
                "value": service_principal_records, **_read_markers(sections["servicePrincipals"]),
            },
        }
        coverage.extend(fanout_rows)
        # The reads whose rows are folded into the two lists above have a section of their own only when they left a
        # gap: a replay of this payload then ends partial, as the live run did.
        if signin_row["status"] != "ok":
            payload[SIGNIN_ACTIVITY_SECTION] = {
                "item_count": signin_row["item_count"], **_read_markers(signin_section),
            }
        for row in fanout_rows:
            if failure := section_failure(row):
                payload[row["name"]] = {"item_count": row["item_count"], **failure}
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=len(application_records) + len(service_principal_records),
            message="App credential collection partially completed" if partial else "",
            coverage=coverage,
        )

    def _fanout_row(self, name: str, endpoint: str, reads: list[ObjectRead], started: float) -> dict[str, Any]:
        failures = [read for read in reads if read.status != STATUS_OK]
        return {
            "collector": self.name,
            "type": "graph",
            "name": name,
            "endpoint": endpoint,
            "status": "failed" if failures else "ok",
            "item_count": len(reads) - len(failures),
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            "error_class": failures[0].error_class if failures else None,
            "error": failures[0].error if failures else None,
            "requested_operation_count": len(reads),
            "failed_operation_count": len(failures),
        }

    def _normalize_application(self, app: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": app.get("id"),
            "display_name": app.get("displayName"),
            "app_id": app.get("appId"),
            "created_date_time": app.get("createdDateTime"),
            "sign_in_audience": app.get("signInAudience"),
            "publisher_domain": app.get("publisherDomain"),
            "password_credentials": _normalize_credentials(app.get("passwordCredentials")),
            "key_credentials": _normalize_credentials(app.get("keyCredentials")),
            "redirect_uris": _classify_redirect_uris(app),
            "required_resource_access": app.get("requiredResourceAccess") or [],
        }

    def _normalize_service_principal(self, sp: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": sp.get("id"),
            "display_name": sp.get("displayName"),
            "app_id": sp.get("appId"),
            "service_principal_type": sp.get("servicePrincipalType"),
            "publisher_name": sp.get("publisherName"),
            "sign_in_audience": sp.get("signInAudience"),
            "account_enabled": sp.get("accountEnabled"),
            "app_owner_organization_id": sp.get("appOwnerOrganizationId"),
            "tags": sp.get("tags") or [],
            "password_credentials": _normalize_credentials(sp.get("passwordCredentials")),
            "key_credentials": _normalize_credentials(sp.get("keyCredentials")),
            "reply_urls": [
                _classify_redirect_uri(uri) for uri in (sp.get("replyUrls") or []) if isinstance(uri, str)
            ],
        }


def _owner_fields(rows: list[dict[str, Any]] | None) -> dict[str, Any]:
    """The owner count (None when the owners were not read) and the owner ids with their types."""
    if rows is None:
        return {"owner_count": None}
    owners = [{"id": str(row["id"]), "@odata.type": row.get("@odata.type")} for row in rows if row.get("id")]
    return {"owner_count": len(rows), **({"owners": owners} if owners else {})}


def _federated_credentials(rows: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    if rows is None:
        return None
    return [
        {
            "id": row.get("id"),
            "name": row.get("name"),
            "issuer": row.get("issuer"),
            "subject": row.get("subject"),
            "audiences": row.get("audiences") or [],
        }
        for row in rows
    ]


def _last_signin_by_app_id(rows: list[dict[str, Any]]) -> dict[str, str]:
    """Map appId (lower-case) to the most recent sign-in timestamp across activity kinds."""
    latest: dict[str, str] = {}
    for row in rows:
        app_id = str(row.get("appId") or "").lower()
        if not app_id:
            continue
        stamps = []
        for key in _SIGNIN_ACTIVITY_KEYS:
            activity = row.get(key)
            if isinstance(activity, dict):
                stamp = activity.get("lastSignInDateTime")
                if isinstance(stamp, str) and stamp:
                    stamps.append(stamp)
        if not stamps:
            continue
        candidate = max(stamps)
        if app_id not in latest or candidate > latest[app_id]:
            latest[app_id] = candidate
    return latest


def _normalize_credentials(credentials: Any) -> list[dict[str, Any]]:
    if not isinstance(credentials, list):
        return []
    rows: list[dict[str, Any]] = []
    for cred in credentials:
        if not isinstance(cred, dict):
            continue
        rows.append(
            {
                "key_id": cred.get("keyId"),
                "display_name": cred.get("displayName"),
                "start_date_time": cred.get("startDateTime"),
                "end_date_time": cred.get("endDateTime"),
                "type": cred.get("type"),
            }
        )
    return rows


def _classify_redirect_uris(app: dict[str, Any]) -> list[dict[str, Any]]:
    uris: list[str] = []
    for section_key in ("web", "spa", "publicClient"):
        section = app.get(section_key)
        if isinstance(section, dict):
            section_uris = section.get("redirectUris")
            if isinstance(section_uris, list):
                uris.extend(uri for uri in section_uris if isinstance(uri, str))
    classified = [_classify_redirect_uri(uri) for uri in uris]
    return classified


def _classify_redirect_uri(uri: str) -> dict[str, Any]:
    parsed = urlparse(uri)
    host = (parsed.hostname or "").lower()
    return {
        "uri": uri,
        "scheme": parsed.scheme.lower(),
        "host": host,
        "is_localhost": host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost"),
        "is_wildcard": "*" in (parsed.netloc or "") or "*" in (parsed.path or ""),
    }
