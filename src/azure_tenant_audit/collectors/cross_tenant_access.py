"""Collector for Microsoft Entra cross-tenant access settings.

Captures the tenant-level cross-tenant access policy, default inbound/outbound
trust posture for B2B Collaboration and B2B Direct Connect, and per-partner
configurations including inbound trust acceptance (MFA, compliant device,
hybrid join) and whether inbound user synchronisation is allowed.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from ..collection_gaps import (
    REASON_FANOUT_LIMIT,
    SECTION_SCOPED,
    TRUNCATION_ERROR_CLASS,
    section_was_cut,
)
from ..graph import GraphClient, GraphError
from ..tenant_identity import canonical_tenant_uuid
from .base import (
    Collector,
    CollectorResult,
    _classify_graph_error,
    _validated_collection,
)

SYNC_READ = "partnerIdentitySynchronization"
SYNC_PARTNER_LIMIT = 100
# Graph v1.0 lists Policy.Read.All for delegated and application access and documents only the successful
# response. A 404 doesn't prove a disabled or absent policy for an otherwise listed partner.
# https://learn.microsoft.com/en-us/graph/api/crosstenantidentitysyncpolicypartner-get?view=graph-rest-1.0
_SYNC_ENDPOINT = "/policies/crossTenantAccessPolicy/partners/{id}/identitySynchronization"
_SYNC_HTTP_ERRORS = {403: "insufficient_permissions", 404: "resource_not_found", 429: "throttled"}
_SYNC_ERRORS = frozenset({"malformed_response", "read_failed", *_SYNC_HTTP_ERRORS.values()})
_SYNC_STATUSES = _SYNC_ERRORS | {"read"}


class CrossTenantAccessCollector(Collector):
    name = "cross_tenant_access"
    description = (
        "Microsoft Entra cross-tenant access policy: default and partner-scoped B2B "
        "Collaboration / B2B Direct Connect access, inbound trust and inbound user synchronisation."
    )
    required_permissions = [
        "Policy.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient | None = context.get("client")
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        payload: dict[str, Any] = {
            "crossTenantAccessPolicy": {"value": []},
            "defaultPolicy": {"value": []},
            "partnerConfigurations": {"value": []},
        }

        root, root_status = self._fetch_json(client, "/policies/crossTenantAccessPolicy")
        coverage.append(self._coverage_row("crossTenantAccessPolicy", "/policies/crossTenantAccessPolicy", root_status, 1 if root else 0))
        if log_event:
            self._log(log_event, "crossTenantAccessPolicy", root_status, 1 if root else 0)
        if root:
            payload["crossTenantAccessPolicy"] = {"value": [root]}

        default_raw, default_status = self._fetch_json(client, "/policies/crossTenantAccessPolicy/default")
        coverage.append(self._coverage_row("default", "/policies/crossTenantAccessPolicy/default", default_status, 1 if default_raw else 0))
        if log_event:
            self._log(log_event, "default", default_status, 1 if default_raw else 0)
        if default_raw:
            payload["defaultPolicy"] = {"value": [_normalize_default_policy(default_raw)]}

        partners_raw, partners_status = self._fetch_collection(client, "/policies/crossTenantAccessPolicy/partners")
        coverage.append(self._coverage_row("partners", "/policies/crossTenantAccessPolicy/partners", partners_status, len(partners_raw)))
        if log_event:
            self._log(log_event, "partners", partners_status, len(partners_raw))
        partners_normalized = [_normalize_partner_configuration(item) for item in partners_raw]
        payload["partnerConfigurations"] = {"value": partners_normalized}

        start = time.perf_counter()
        sync = _collect_partner_sync(client, payload["partnerConfigurations"], partners_status["status"])
        payload[SYNC_READ] = sync
        cut = sync["collection_truncated"]
        error_class = sync.get("error_class") or (TRUNCATION_ERROR_CLASS if cut else None)
        sync_status = {
            "status": ("failed" if partners_status["status"] != "ok" else "partial" if error_class else "ok"),
            "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            "error_class": error_class,
            "error": None,
        }
        sync_coverage = self._coverage_row(SYNC_READ, _SYNC_ENDPOINT, sync_status, len(sync["value"]))
        sync_coverage.update(
            collection_truncated=cut, result_limit=SYNC_PARTNER_LIMIT, **{SECTION_SCOPED: True},
        )
        if cut:
            sync_coverage["truncation_reason"] = REASON_FANOUT_LIMIT
        coverage.append(sync_coverage)
        if log_event:
            self._log(log_event, SYNC_READ, sync_status, len(sync["value"]))

        partial = any(row.get("status") != "ok" and not row.get(SECTION_SCOPED) for row in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=sum(int(row.get("item_count") or 0) for row in coverage),
            message="Cross-tenant access collection partially completed" if partial else "",
            coverage=coverage,
        )

    @staticmethod
    def _fetch_json(
        client: GraphClient | None, path: str
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        start = time.perf_counter()
        status: dict[str, Any] = {"status": "ok", "duration_ms": 0.0, "error_class": None, "error": None}
        try:
            if client is None or not hasattr(client, "get_json"):
                raise GraphError("graph client unavailable", request=path)
            response = client.get_json(path)
        except Exception as exc:  # noqa: BLE001
            status["status"] = "failed"
            status["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
            status["error_class"], status["error"] = _classify_graph_error(exc)
            return None, status
        status["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
        if isinstance(response, dict):
            return response, status
        return None, status

    @staticmethod
    def _fetch_collection(
        client: GraphClient | None, path: str
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        start = time.perf_counter()
        status: dict[str, Any] = {"status": "ok", "duration_ms": 0.0, "error_class": None, "error": None}
        items: list[dict[str, Any]] = []
        try:
            if client is None or not hasattr(client, "get_all"):
                raise GraphError("graph client unavailable", request=path)
            items = _validated_collection(client, path, {})
        except Exception as exc:  # noqa: BLE001
            status["status"] = "failed"
            status["error_class"], status["error"] = _classify_graph_error(exc)
        status["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
        return items, status

    def _coverage_row(self, name: str, endpoint: str, status: dict[str, Any], item_count: int) -> dict[str, Any]:
        return {
            "collector": self.name,
            "type": "graph",
            "name": name,
            "endpoint": endpoint,
            "status": status["status"],
            "item_count": item_count,
            "duration_ms": status["duration_ms"],
            "error_class": status["error_class"],
            "error": status["error"],
        }

    def _log(self, log_event: Callable[[str, str, dict[str, Any] | None], None], name: str, status: dict[str, Any], item_count: int) -> None:
        log_event(
            "collector.endpoint.finished",
            "Collector endpoint request completed",
            {
                "collector": self.name,
                "endpoint_name": name,
                "status": status["status"],
                "item_count": item_count,
                "duration_ms": status["duration_ms"],
                "error_class": status["error_class"],
            },
        )


def _partner_ids(inventory: Any) -> tuple[list[str], bool]:
    rows = inventory.get("value") if isinstance(inventory, dict) else None
    if not isinstance(rows, list) or inventory.get("error_class") or inventory.get("error"):
        return [], True
    ids = {
        canonical_tenant_uuid(row.get("tenant_id")) if isinstance(row, dict) else None
        for row in rows
    }
    return sorted(tenant_id for tenant_id in ids if tenant_id is not None), None in ids or section_was_cut(inventory)


def _read_sync(client: GraphClient, tenant_id: str) -> dict[str, Any]:
    row: dict[str, Any] = {"tenant_id": tenant_id}
    try:
        body = client.get_json(
            f"/policies/crossTenantAccessPolicy/partners/{tenant_id}/identitySynchronization",
            params={"$select": "tenantId,userSyncInbound"},
        )
    except ValueError:
        return {**row, "read_status": "malformed_response"}
    except GraphError as exc:
        return {**row, "read_status": _SYNC_HTTP_ERRORS.get(exc.status, "read_failed")}
    except Exception:  # noqa: BLE001
        return {**row, "read_status": "read_failed"}
    inbound = body.get("userSyncInbound") if isinstance(body, dict) else None
    allowed = inbound.get("isSyncAllowed") if isinstance(inbound, dict) else None
    if (type(allowed) is not bool or canonical_tenant_uuid(body.get("tenantId")) != tenant_id
            or "error" in body):
        return {**row, "read_status": "malformed_response"}
    return {**row, "read_status": "read", "is_sync_allowed": allowed}


def _collect_partner_sync(client: GraphClient | None, inventory: Any, list_status: str) -> dict[str, Any]:
    ids, _ = _partner_ids(inventory)
    if list_status != "ok" or client is None:
        return {"value": [], "partner_count": 0, "collection_truncated": False, "error_class": "partner_list_unreadable"}
    return sanitise_partner_sync(
        {
            "value": [_read_sync(client, tenant_id) for tenant_id in ids[:SYNC_PARTNER_LIMIT]],
            "partner_count": len(ids),
            "collection_truncated": len(ids) > SYNC_PARTNER_LIMIT,
        },
        inventory,
    )


def sanitise_partner_sync(section: Any, inventory: Any) -> dict[str, Any]:
    """Keep the same metadata in live and replay bundles and bind each result to the listed partner."""
    ids, malformed_inventory = _partner_ids(inventory)
    cut = len(ids) > SYNC_PARTNER_LIMIT
    result: dict[str, Any] = {"value": [], "partner_count": len(ids), "collection_truncated": cut}
    if cut:
        result.update(result_limit=SYNC_PARTNER_LIMIT, truncation_reason=REASON_FANOUT_LIMIT)
    saved = section.get("error_class") if isinstance(section, dict) else None
    if saved == "partner_list_unreadable":
        return {**result, "error_class": "partner_list_unreadable"}
    known_error = isinstance(saved, str) and (saved in _SYNC_ERRORS or saved == "malformed_partner_list")
    if (not isinstance(section, dict) or "error" in section
            or ("error_class" in section and not known_error)
            or type(section.get("partner_count")) is not int or section["partner_count"] != len(ids)
            or section.get("collection_truncated") is not cut or not isinstance(section.get("value"), list)
            or len(section["value"]) > SYNC_PARTNER_LIMIT):
        return {**result, "error_class": "malformed_response"}
    expected = set(ids[:SYNC_PARTNER_LIMIT])
    by_partner: dict[str, list[dict[str, Any]]] = {}
    malformed = False
    for row in section["value"]:
        tenant_id = canonical_tenant_uuid(row.get("tenant_id")) if isinstance(row, dict) else None
        if tenant_id not in expected:
            malformed = True
            continue
        by_partner.setdefault(tenant_id, []).append(row)
    errors = ["malformed_partner_list"] if malformed_inventory else []
    if malformed:
        errors.append("malformed_response")
    for tenant_id in ids[:SYNC_PARTNER_LIMIT]:
        matches = by_partner.get(tenant_id, [])
        row = matches[0] if len(matches) == 1 else {}
        status = row.get("read_status")
        allowed = row.get("is_sync_allowed")
        if (not isinstance(status, str) or status not in _SYNC_STATUSES or "error" in row
                or (type(allowed) is not bool if status == "read" else "is_sync_allowed" in row)):
            status = "malformed_response"
        kept = {"tenant_id": tenant_id, "read_status": status}
        if status == "read":
            kept["is_sync_allowed"] = allowed
        else:
            errors.append(status)
        result["value"].append(kept)
    # A second pass over a sanitised replay must retain failures even though their input text has been removed.
    if saved:
        errors.insert(0, saved)
    if errors:
        result["error_class"] = errors[0]
    return result


def _access_type(section: dict[str, Any] | None, key: str) -> Any:
    if not isinstance(section, dict):
        return None
    inner = section.get(key)
    if not isinstance(inner, dict):
        return None
    return inner.get("accessType")


def _normalize_default_policy(payload: dict[str, Any]) -> dict[str, Any]:
    inbound_trust = payload.get("inboundTrust") or {}
    auto_consent = payload.get("automaticUserConsentSettings") or {}
    return {
        "id": "default",
        "is_service_default": bool(payload.get("isServiceDefault")),
        "b2b_collaboration_outbound_access": _access_type(payload.get("b2bCollaborationOutbound"), "applications"),
        "b2b_collaboration_inbound_access": _access_type(payload.get("b2bCollaborationInbound"), "applications"),
        "b2b_direct_connect_outbound_access": _access_type(payload.get("b2bDirectConnectOutbound"), "applications"),
        "b2b_direct_connect_inbound_access": _access_type(payload.get("b2bDirectConnectInbound"), "applications"),
        "inbound_trust_mfa_accepted": bool(inbound_trust.get("isMfaAccepted")),
        "inbound_trust_compliant_device_accepted": bool(inbound_trust.get("isCompliantDeviceAccepted")),
        "inbound_trust_hybrid_aad_joined_accepted": bool(inbound_trust.get("isHybridAzureADJoinedDeviceAccepted")),
        "automatic_user_consent_inbound_allowed": bool(auto_consent.get("inboundAllowed")),
        "automatic_user_consent_outbound_allowed": bool(auto_consent.get("outboundAllowed")),
    }


def _inherited_flag(section: Any, key: str) -> bool | None:
    """A partner trust flag; None when the partner leaves it (or the whole section) null to inherit the default."""
    if not isinstance(section, dict) or section.get(key) is None:
        return None
    return bool(section.get(key))


def _normalize_partner_configuration(payload: dict[str, Any]) -> dict[str, Any]:
    inbound_trust = payload.get("inboundTrust")
    return {
        "id": str(payload.get("tenantId") or ""),
        "tenant_id": payload.get("tenantId"),
        "is_service_provider": flag if isinstance(flag := payload.get("isServiceProvider"), bool) else None,
        "b2b_collaboration_outbound_access": _access_type(payload.get("b2bCollaborationOutbound"), "applications"),
        "b2b_collaboration_inbound_access": _access_type(payload.get("b2bCollaborationInbound"), "applications"),
        "b2b_direct_connect_outbound_access": _access_type(payload.get("b2bDirectConnectOutbound"), "applications"),
        "b2b_direct_connect_inbound_access": _access_type(payload.get("b2bDirectConnectInbound"), "applications"),
        "inbound_trust_mfa_accepted": _inherited_flag(inbound_trust, "isMfaAccepted"),
        "inbound_trust_compliant_device_accepted": _inherited_flag(inbound_trust, "isCompliantDeviceAccepted"),
        "inbound_trust_hybrid_aad_joined_accepted": _inherited_flag(inbound_trust, "isHybridAzureADJoinedDeviceAccepted"),
    }
