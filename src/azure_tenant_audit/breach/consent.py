"""Breach sweep rule for high-scope OAuth consent to an unverified application (signal ``m365.consent_grant``).

Reads ``application_consents`` (delegated grants only) and the client's ``service_principals`` record
(``verified_publisher_state``, ``app_owner_organization_id``). Nothing is raised for a client whose publisher state or
owner tenant was not read, or when this tenant's own id cannot be told: those are not assessed, never clear.
"""
from __future__ import annotations

import json
from datetime import datetime
from functools import lru_cache
from typing import Any

from ..resources import resolve_resource_path
from . import catalogue, register

SIGNAL_ID = "m365.consent_grant"
RULE_ID = "breach.unverified_app_high_scope_consent"
RISKY_PERMISSIONS_PATH = "configs/risky-delegated-permissions.json"
EXTRA_HIGH_SCOPES = frozenset({"Mail.Send", "full_access_as_user", "EWS.AccessAsUser.All"})
HIGH_RISK_LEVELS = frozenset({"High", "Critical"})


@lru_cache(maxsize=1)
def high_scopes() -> frozenset[str]:
    """Delegated permission names rated High or Critical in the shipped classification, plus mail-send and EWS access."""
    payload = json.loads(resolve_resource_path(RISKY_PERMISSIONS_PATH).read_text(encoding="utf-8"))
    names = {
        str(permission["Name"])
        for resource in (payload.get("permissions") or {}).values()
        for permission in (resource.get("Delegated") or {}).values()
        if permission.get("RiskLevel") in HIGH_RISK_LEVELS
    }
    return frozenset(names | EXTRA_HIGH_SCOPES)


def _records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]]:
    rows = (snapshot.get(section) or {}).get("records") or []
    return [row for row in rows if isinstance(row, dict)]


def _microsoft_tenants() -> set[str]:
    for signal in catalogue("m365"):
        if signal["id"] == "m365.app_credential":
            return {str(value).lower() for value in (signal.get("parameters") or {}).get("microsoft_tenant_ids") or []}
    return set()


def _owner_tenants(snapshot: dict[str, Any]) -> dict[str, str]:
    """Service principal id -> the tenant that owns its application, from both principal sections."""
    owners: dict[str, str] = {}
    for section in ("service_principal_credential_objects", "service_principals"):
        for record in _records(snapshot, section):
            if record.get("id") and record.get("app_owner_organization_id"):
                owners[str(record["id"])] = str(record["app_owner_organization_id"]).lower()
    return owners


def _own_tenants(snapshot: dict[str, Any], owners: dict[str, str]) -> set[str]:
    """This tenant's id: the owner of every principal whose application is registered here. Empty when none is read."""
    registered = {
        str(record["app_id"]).lower()
        for section in ("applications", "application_credential_objects")
        for record in _records(snapshot, section)
        if record.get("app_id")
    }
    return {
        owners[str(record["id"])]
        for record in _records(snapshot, "service_principals") + _records(snapshot, "service_principal_credential_objects")
        if str(record.get("app_id") or "").lower() in registered and str(record.get("id")) in owners
    }


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to why it could not judge. Delegated grants with no registered application read (no own tenant to
    tell a third party from) cannot be judged, and the rule raises nothing: that is a gap, not a clean read."""
    grants = [row for row in _records(snapshot, "application_consents") if row.get("source_name") in (None, "oauth2PermissionGrants")]
    if grants and not _own_tenants(snapshot, _owner_tenants(snapshot)):
        return {RULE_ID: "own_tenant_unknown"}
    return {}


@register
def unverified_app_high_scope_consent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A delegated grant of a high-risk scope to a third-party client with no verified publisher."""
    from .. import findings as core

    owners = _owner_tenants(snapshot)
    own = _own_tenants(snapshot, owners)
    if not own:
        return []
    trusted = own | _microsoft_tenants()
    clients = {str(record["id"]): record for record in _records(snapshot, "service_principals") if record.get("id")}
    risky = high_scopes()
    findings = []
    for grant in _records(snapshot, "application_consents"):
        if grant.get("source_name") not in (None, "oauth2PermissionGrants"):
            continue
        client_id = str(grant.get("service_principal_id") or "")
        client = clients.get(client_id)
        scopes = sorted({token for token in str(grant.get("scope") or "").split() if token} & risky)
        if not scopes or client is None or client.get("verified_publisher_state") != "unverified":
            continue
        owner = owners.get(client_id)
        if owner is None or owner in trusted:
            continue
        returned = {
            "high_risk_scopes": scopes,
            "consent_type": grant.get("consent_type"),
            "client_app_id": client.get("app_id"),
            "client_owner_tenant_id": owner,
            "verified_publisher": False,
        }
        findings.append(
            core._finalize_finding(
                {
                    "id": f"breach:unverified_app_high_scope_consent:{grant.get('id')}",
                    "rule_id": "breach.unverified_app_high_scope_consent",
                    "severity": "high",
                    "category": "persistence",
                    "title": "High-scope consent granted to an unverified application",
                    "status": "open",
                    "collector": "app_consent",
                    "affected_objects": [grant.get("service_principal_name") or client.get("display_name") or client_id],
                    "evidence": {"grant_id": grant.get("id"), "client_id": client_id, **returned},
                    "returned_value": returned,
                    "evidence_refs": core._normalized_evidence_refs("application_consents", grant, "app_consent"),
                    **core._metadata_for("breach.unverified_app_high_scope_consent"),
                }
            )
        )
    return findings
