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
    section_was_cut,
)
from ..graph import GraphClient, GraphError
from ..tenant_identity import canonical_tenant_uuid
from .base import (
    Collector,
    CollectorResult,
    _classify_graph_error,
    _validated_collection,
    section_failure,
)

SYNC_READ = "partnerIdentitySynchronization"
_PARTNERS_ENDPOINT = "/policies/crossTenantAccessPolicy/partners"
# Saved bundles from the per-partner GET used this cap and these error statuses.
_LEGACY_SYNC_PARTNER_LIMIT = 100
_SYNC_ERRORS = frozenset({"malformed_response", "read_failed", "insufficient_permissions", "resource_not_found", "throttled"})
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
        payload["crossTenantAccessPolicy"].update(section_failure(root_status))

        default_raw, default_status = self._fetch_json(client, "/policies/crossTenantAccessPolicy/default")
        coverage.append(self._coverage_row("default", "/policies/crossTenantAccessPolicy/default", default_status, 1 if default_raw else 0))
        if log_event:
            self._log(log_event, "default", default_status, 1 if default_raw else 0)
        if default_raw:
            payload["defaultPolicy"] = {"value": [_normalize_default_policy(default_raw)]}
        payload["defaultPolicy"].update(section_failure(default_status))

        partners_raw, partners_status = self._fetch_partners(client)
        coverage.append(self._coverage_row("partners", _PARTNERS_ENDPOINT, partners_status, len(partners_raw)))
        if log_event:
            self._log(log_event, "partners", partners_status, len(partners_raw))
        partners_normalized = [_normalize_partner_configuration(item) for item in partners_raw]
        payload["partnerConfigurations"] = {"value": partners_normalized, **section_failure(partners_status)}

        start = time.perf_counter()
        sync = _collect_partner_sync(partners_raw, payload["partnerConfigurations"], partners_status["status"])
        payload[SYNC_READ] = sync
        error_class = sync.get("error_class")
        sync_status = {
            "status": ("failed" if partners_status["status"] != "ok" else "partial" if error_class else "ok"),
            "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            "error_class": error_class,
            "error": None,
        }
        sync_coverage = self._coverage_row(SYNC_READ, _PARTNERS_ENDPOINT, sync_status, len(sync["value"]))
        sync_coverage.update(type="derived", **{SECTION_SCOPED: True})
        coverage.append(sync_coverage)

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
        # An answer that is no object says nothing about the policy, so it is a failed read and never an empty policy.
        status.update(status="failed", error_class="malformed_response", error="The policy reply was not a JSON object.")
        return None, status

    @staticmethod
    def _fetch_partners(client: GraphClient | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        start = time.perf_counter()
        status: dict[str, Any] = {"status": "ok", "duration_ms": 0.0, "error_class": None, "error": None}
        items: list[dict[str, Any]] = []
        try:
            if client is None or not hasattr(client, "get_all"):
                raise GraphError("graph client unavailable", request=_PARTNERS_ENDPOINT)
            # Graph v1.0 List partners, example 2. Keep the other partner policy fields for the access rules.
            # https://learn.microsoft.com/en-us/graph/api/crosstenantaccesspolicy-list-partners?view=graph-rest-1.0
            items = _validated_collection(client, _PARTNERS_ENDPOINT, params={"$expand": "identitySynchronization"})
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


def _read_sync(partner: dict[str, Any]) -> dict[str, Any]:
    tenant_id = canonical_tenant_uuid(partner.get("tenantId"))
    row = {"tenant_id": tenant_id, "read_status": "malformed_response"}
    if tenant_id is None or "error" in partner:
        return row
    body = partner.get("identitySynchronization")
    if body is None:
        return {**row, "read_status": "read", "is_sync_allowed": False}
    inbound = body.get("userSyncInbound") if isinstance(body, dict) else None
    allowed = inbound.get("isSyncAllowed") if isinstance(inbound, dict) else None
    if (type(allowed) is not bool or canonical_tenant_uuid(body.get("tenantId")) != tenant_id
            or "error" in body):
        return row
    return {**row, "read_status": "read", "is_sync_allowed": allowed}


def _collect_partner_sync(partners: list[dict[str, Any]], inventory: dict[str, Any], list_status: str) -> dict[str, Any]:
    ids, _ = _partner_ids(inventory)
    if list_status != "ok":
        return {"value": [], "partner_count": 0, "collection_truncated": False, "error_class": "partner_list_unreadable"}
    return sanitise_partner_sync(
        {
            "value": [_read_sync(partner) for partner in partners],
            "partner_count": len(ids),
            "collection_truncated": False,
        },
        inventory,
    )


def sanitise_partner_sync(section: Any, inventory: Any) -> dict[str, Any]:
    """Keep the same metadata in live and replay bundles and bind each result to the listed partner."""
    ids, malformed_inventory = _partner_ids(inventory)
    cut = (len(ids) > _LEGACY_SYNC_PARTNER_LIMIT and isinstance(section, dict)
           and section.get("collection_truncated") is True)
    result: dict[str, Any] = {"value": [], "partner_count": len(ids), "collection_truncated": cut}
    if cut:
        result.update(result_limit=_LEGACY_SYNC_PARTNER_LIMIT, truncation_reason=REASON_FANOUT_LIMIT)
    saved = section.get("error_class") if isinstance(section, dict) else None
    if saved == "partner_list_unreadable":
        return {**result, "error_class": "partner_list_unreadable"}
    known_error = isinstance(saved, str) and (saved in _SYNC_ERRORS or saved == "malformed_partner_list")
    section_ids = ids[:_LEGACY_SYNC_PARTNER_LIMIT] if cut else ids
    if (not isinstance(section, dict) or "error" in section
            or ("error_class" in section and not known_error)
            or type(section.get("partner_count")) is not int or section["partner_count"] != len(ids)
            or section.get("collection_truncated") is not cut or not isinstance(section.get("value"), list)
            or (cut and len(section["value"]) > _LEGACY_SYNC_PARTNER_LIMIT)):
        return {**result, "error_class": "malformed_response"}
    expected = set(section_ids)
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
    for tenant_id in section_ids:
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


# Graph policy section of each ``<name>_access`` setting.
_ACCESS_SECTIONS = {
    "b2b_collaboration_outbound": "b2bCollaborationOutbound",
    "b2b_collaboration_inbound": "b2bCollaborationInbound",
    "b2b_direct_connect_outbound": "b2bDirectConnectOutbound",
    "b2b_direct_connect_inbound": "b2bDirectConnectInbound",
}
# The two halves of an access setting, and the target that means all of them.
_ACCESS_HALVES = {
    "users_and_groups": ("usersAndGroups", "allusers"),
    "applications": ("applications", "allapplications"),
}


def _access_half(section: dict[str, Any], key: str, everything: str) -> tuple[str, dict[str, Any] | None]:
    """One half as ``allowed`` or ``blocked`` (for all targets), ``scoped`` or ``unknown``, with what was read."""
    half = section.get(key)
    if not isinstance(half, dict):
        return "unknown", None
    access = str(half.get("accessType") or "").lower()
    rows = half.get("targets") if isinstance(half.get("targets"), list) else []
    targets = [row["target"] for row in rows if isinstance(row, dict) and isinstance(row.get("target"), str)]
    scope = {"access_type": half.get("accessType"), "targets": targets}
    if access not in {"allowed", "blocked"} or not targets or len(targets) != len(rows):
        return "unknown", scope
    return (access if everything in {target.lower() for target in targets} else "scoped"), scope


def _access_setting(section: Any, key: str) -> dict[str, Any]:
    """An access setting and its scope, from ``accessType`` read together with the targets it applies to.

    Access needs both halves, so blocking every user or every application blocks it all, and only allowing both allows
    it all. A setting for some targets is ``scoped``: the opposite applies to everything it does not name. ``None``
    means that the policy leaves the setting out (a partner then inherits the default).
    """
    if section is None:
        return {key: None}
    halves = {
        name: _access_half(section if isinstance(section, dict) else {}, field, everything)
        for name, (field, everything) in _ACCESS_HALVES.items()
    }
    states = {state for state, _ in halves.values()}
    if "blocked" in states:
        access = "blocked"
    elif "unknown" in states:
        access = "unknown"
    else:
        access = "scoped" if "scoped" in states else "allowed"
    return {key: access, f"{key}_scope": {name: scope for name, (_, scope) in halves.items() if scope is not None}}


def _access_settings(payload: dict[str, Any]) -> dict[str, Any]:
    settings: dict[str, Any] = {}
    for name, field in _ACCESS_SECTIONS.items():
        settings.update(_access_setting(payload.get(field), f"{name}_access"))
    return settings


def _default_flag(section: Any, key: str) -> bool | None:
    """A flag of the default policy; None when it is missing or no Boolean, because nothing stands in for the default."""
    value = section.get(key) if isinstance(section, dict) else None
    return value if isinstance(value, bool) else None


def _normalize_default_policy(payload: dict[str, Any]) -> dict[str, Any]:
    inbound_trust = payload.get("inboundTrust")
    auto_consent = payload.get("automaticUserConsentSettings")
    return {
        "id": "default",
        "is_service_default": _default_flag(payload, "isServiceDefault"),
        **_access_settings(payload),
        "inbound_trust_mfa_accepted": _default_flag(inbound_trust, "isMfaAccepted"),
        "inbound_trust_compliant_device_accepted": _default_flag(inbound_trust, "isCompliantDeviceAccepted"),
        "inbound_trust_hybrid_aad_joined_accepted": _default_flag(inbound_trust, "isHybridAzureADJoinedDeviceAccepted"),
        "automatic_user_consent_inbound_allowed": _default_flag(auto_consent, "inboundAllowed"),
        "automatic_user_consent_outbound_allowed": _default_flag(auto_consent, "outboundAllowed"),
    }


def _inherited_flag(section: Any, key: str) -> bool | str | None:
    """A partner trust flag; None when the partner leaves it (or the whole section) null to inherit the default.

    ``unknown`` means that the partner sets something that cannot be read, so the default must not stand in for it.
    """
    value = section.get(key) if isinstance(section, dict) else section
    return value if value is None or (isinstance(section, dict) and isinstance(value, bool)) else "unknown"


def _normalize_partner_configuration(payload: dict[str, Any]) -> dict[str, Any]:
    inbound_trust = payload.get("inboundTrust")
    return {
        "id": str(payload.get("tenantId") or ""),
        "tenant_id": payload.get("tenantId"),
        "is_service_provider": flag if isinstance(flag := payload.get("isServiceProvider"), bool) else None,
        **_access_settings(payload),
        "inbound_trust_mfa_accepted": _inherited_flag(inbound_trust, "isMfaAccepted"),
        "inbound_trust_compliant_device_accepted": _inherited_flag(inbound_trust, "isCompliantDeviceAccepted"),
        "inbound_trust_hybrid_aad_joined_accepted": _inherited_flag(inbound_trust, "isHybridAzureADJoinedDeviceAccepted"),
    }
