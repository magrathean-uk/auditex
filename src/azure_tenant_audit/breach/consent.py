"""Breach sweep rules for OAuth consent (signal ``m365.consent_grant``).

Reads ``application_consents`` (delegated grants only) and the client's ``service_principals`` record
(``verified_publisher_state``, ``app_owner_organization_id``), judged per high-risk grant. Nothing is raised for a
grant whose client, publisher state or owner tenant was not read, or when this tenant's own id cannot be told: each
such grant is a coverage gap (:func:`gaps`), never clear.

Recent consents use the bounded directory audit read and its minimised grant scopes.
"""
from __future__ import annotations

import json
from datetime import datetime
from functools import lru_cache
from typing import Any

from ..application_audit import CONSENT_ACTIVITY, consent_grant
from ..resources import resolve_resource_path
from . import catalogue, register, register_coverage
from ._application_changes import SECTION, audited_changes
from ._build import finding

SIGNAL_ID = "m365.consent_grant"
RULE_ID = "breach.unverified_app_high_scope_consent"
RECENT_RULE_ID = "breach.consent_granted_recent"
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


@lru_cache(maxsize=1)
def _folded_high_scopes() -> frozenset[str]:
    return frozenset(name.casefold() for name in high_scopes())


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


def _delegated_grants(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for row in _records(snapshot, "application_consents") if row.get("source_name") in (None, "oauth2PermissionGrants")]


def _judge(snapshot: dict[str, Any]) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str, list[str]]], list[str]]:
    """Each risky delegated grant judged on its own client: (hits, ids of grants that could not be judged).

    A hit is (grant, client, owner tenant, high-risk scopes). A grant with a high-risk scope cannot be judged when its
    client principal was not read, or when the publisher state or owner tenant the verdict needs is unknown: a
    verified publisher or a trusted owner (this tenant, Microsoft) clears a grant on its own, an unverified one needs
    a known third-party owner. Every grant cannot be judged while this tenant's own id is unknown.
    """
    owners = _owner_tenants(snapshot)
    own = _own_tenants(snapshot, owners)
    trusted = own | _microsoft_tenants()
    clients = {str(record["id"]): record for record in _records(snapshot, "service_principals") if record.get("id")}
    risky = _folded_high_scopes()
    hits: list[tuple[dict[str, Any], dict[str, Any], str, list[str]]] = []
    unknown: list[str] = []
    for grant in _delegated_grants(snapshot):
        scope = grant.get("scope")
        scopes = sorted({token for token in scope.split() if token.casefold() in risky}) if isinstance(scope, str) else []
        if not scopes:
            continue
        client_id = str(grant.get("service_principal_id") or "")
        client = clients.get(client_id)
        owner = owners.get(client_id)
        state = client.get("verified_publisher_state") if client is not None else None
        if client is None or not own:
            unknown.append(str(grant.get("id")))
        elif state == "verified" or (owner is not None and owner in trusted):
            continue
        elif state != "unverified" or owner is None:
            unknown.append(str(grant.get("id")))
        else:
            hits.append((grant, client, owner, scopes))
    return hits, unknown


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to why it could not judge: this tenant's own id unknown (no registered application read, so a third
    party cannot be told), or a high-risk grant whose client, publisher state or owner tenant was not read. Either is
    a gap, never a clean read; the rule still raises what it could judge."""
    grants = _delegated_grants(snapshot)
    if grants and not _own_tenants(snapshot, _owner_tenants(snapshot)):
        return {RULE_ID: "own_tenant_unknown"}
    if _judge(snapshot)[1]:
        return {RULE_ID: "client_state_unknown"}
    return {}


@register_coverage
def coverage(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> tuple[dict[str, str], dict[str, str]]:
    return gaps(snapshot), {}


@register
def unverified_app_high_scope_consent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A delegated grant of a high-risk scope to a third-party client with no verified publisher."""
    from .. import findings as core

    findings = []
    for grant, client, owner, scopes in _judge(snapshot)[0]:
        client_id = str(grant.get("service_principal_id") or "")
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


def _recent_consents(
    snapshot: dict[str, Any], now: datetime | None, window_days: int,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], str | None]:
    return audited_changes(
        snapshot, now=now, window_days=window_days, activities=(CONSENT_ACTIVITY,),
        field="consent_grants", project=consent_grant,
    )


@register_coverage
def recent_consent_coverage(
    snapshot: dict[str, Any], *, now: datetime | None = None, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    _, gap = _recent_consents(snapshot, now, window_days)
    return ({RECENT_RULE_ID: gap} if gap else {}), {}


@register
def consent_granted_recent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    changes, _ = _recent_consents(snapshot, now, window_days)
    if not changes:
        return []
    risky = _folded_high_scopes()
    findings = {}
    for event, grant in changes:
        principal_id = grant["service_principal_id"]
        scope_names = grant["permission_names"]
        high_risk = [name for name in scope_names if name.casefold() in risky]
        finding_id = f"breach:consent_granted_recent:{event['id']}:{principal_id}"
        findings[finding_id] = finding(
            finding_id=finding_id,
            rule_id=RECENT_RULE_ID,
            severity="high" if high_risk else "medium",
            title="Application consent granted inside the breach window",
            collector="security",
            section=SECTION,
            record={key: event[key] for key in ("id", "key", "activity_time") if key in event},
            affected=[principal_id],
            returned_value={**grant, "high_risk_scopes": high_risk},
        )
    return list(findings.values())
