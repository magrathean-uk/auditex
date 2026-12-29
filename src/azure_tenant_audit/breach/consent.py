"""Breach sweep rules for OAuth consent (signal ``m365.consent_grant``).

Reads ``application_consents`` (delegated grants and application permissions) and the client's ``service_principals``
record (``verified_publisher_state``, ``app_owner_organization_id``), judged per high-risk grant. Nothing is raised for
a grant whose client, publisher state or owner tenant was not read, whose application permission is not one the shipped
classification knows, or when this tenant's own id cannot be told: each such grant is a coverage gap (:func:`gaps`),
never clear.

Recent consents use the bounded directory audit read and its minimised grant scopes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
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
RISKY_APP_PERMISSIONS_PATH = "configs/risky-application-permissions.json"
# An assignment with this id grants access to the resource itself and none of its permissions.
DEFAULT_ACCESS_ROLE_ID = "00000000-0000-0000-0000-000000000000"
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


@lru_cache(maxsize=1)
def _application_permissions() -> tuple[dict[str, str], dict[str, bool]]:
    """The shipped classification: permission id to name, and case-folded name to whether any resource rates it High
    or Critical."""
    payload = json.loads(resolve_resource_path(RISKY_APP_PERMISSIONS_PATH).read_text(encoding="utf-8"))
    names: dict[str, str] = {}
    high: dict[str, bool] = {}
    for resource in payload["permissions"].values():
        for permission_id, permission in resource["Application"].items():
            name = str(permission["Name"])
            names[permission_id.lower()] = name
            high[name.casefold()] = high.get(name.casefold(), False) or permission["RiskLevel"] in HIGH_RISK_LEVELS
    return names, high


def app_role_name(assignment: dict[str, Any]) -> str | None:
    """The permission an app role assignment grants. Graph returns the role's id only, so the name is looked up."""
    value = assignment.get("app_role_value")
    if isinstance(value, str) and value:
        return value
    return _application_permissions()[0].get(str(assignment.get("app_role_id") or "").lower())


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


def _app_role_grants(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        row for row in _records(snapshot, "application_consents")
        if row.get("source_name") == "servicePrincipalAppRoleAssignments"
        and str(row.get("principal_type") or "ServicePrincipal").lower() == "serviceprincipal"
        and str(row.get("app_role_id") or "").lower() != DEFAULT_ACCESS_ROLE_ID
    ]


def _risky_grants(snapshot: dict[str, Any]) -> list[tuple[dict[str, Any], str, list[str] | None]]:
    """(grant, client principal id, high-risk permissions) for each grant that needs judging. The permissions are None
    for an application permission the classification does not know."""
    risky = _folded_high_scopes()
    grants: list[tuple[dict[str, Any], str, list[str] | None]] = []
    for grant in _delegated_grants(snapshot):
        scope = grant.get("scope")
        scopes = sorted({token for token in scope.split() if token.casefold() in risky}) if isinstance(scope, str) else []
        if scopes:
            grants.append((grant, str(grant.get("service_principal_id") or ""), scopes))
    high = _application_permissions()[1]
    for grant in _app_role_grants(snapshot):
        name = app_role_name(grant)
        rated = high.get(name.casefold()) if name else None
        if rated is not False:
            grants.append((grant, str(grant.get("principal_id") or ""), [name] if name and rated else None))
    return grants


def _judge(snapshot: dict[str, Any]) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str, list[str]]], list[str]]:
    """Each risky grant judged on its own client: (hits, why the grants that could not be judged were not).

    A hit is (grant, client, owner tenant, high-risk permissions). A grant with a high-risk scope cannot be judged when its
    client principal was not read, or when the publisher state or owner tenant the verdict needs is unknown: a
    verified publisher or a trusted owner (this tenant, Microsoft) clears a grant on its own, an unverified one needs
    a known third-party owner. Every grant cannot be judged while this tenant's own id is unknown.
    """
    owners = _owner_tenants(snapshot)
    own = _own_tenants(snapshot, owners)
    trusted = own | _microsoft_tenants()
    clients = {str(record["id"]): record for record in _records(snapshot, "service_principals") if record.get("id")}
    hits: list[tuple[dict[str, Any], dict[str, Any], str, list[str]]] = []
    unknown: list[str] = []
    for grant, client_id, scopes in _risky_grants(snapshot):
        client = clients.get(client_id)
        owner = owners.get(client_id)
        state = client.get("verified_publisher_state") if client is not None else None
        if client is None or not own:
            unknown.append("client_state_unknown")
        elif state == "verified" or (owner is not None and owner in trusted):
            continue
        elif state != "unverified" or owner is None:
            unknown.append("client_state_unknown")
        elif scopes is None:
            unknown.append("app_role_unresolved")
        else:
            hits.append((grant, client, owner, scopes))
    return hits, unknown


def gaps(snapshot: dict[str, Any]) -> dict[str, str]:
    """Rule id to why it could not judge: this tenant's own id unknown (no registered application read, so a third
    party cannot be told), a high-risk grant whose client, publisher state or owner tenant was not read, or an
    unverified third party's application permission that the classification does not know. Each is a gap, never a clean
    read; the rule still raises what it could judge."""
    unknown = _judge(snapshot)[1]
    if (unknown or _delegated_grants(snapshot)) and not _own_tenants(snapshot, _owner_tenants(snapshot)):
        return {RULE_ID: "own_tenant_unknown"}
    return {RULE_ID: "client_state_unknown" if "client_state_unknown" in unknown else unknown[0]} if unknown else {}


@register_coverage
def coverage(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> tuple[dict[str, str], dict[str, str]]:
    return gaps(snapshot), {}


@register
def unverified_app_high_scope_consent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A high-risk delegated scope or application permission held by a third-party client with no verified publisher."""
    from .. import findings as core

    findings = []
    for grant, client, owner, scopes in _judge(snapshot)[0]:
        # An app role assignment names the resource as its service principal; the holder is the client judged here.
        client_id = str(client["id"])
        delegated = grant.get("source_name") != "servicePrincipalAppRoleAssignments"
        name = grant.get("service_principal_name") if delegated else grant.get("principal_display_name")
        returned = {
            "high_risk_scopes": scopes,
            "permission_type": "delegated" if delegated else "application",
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
                    "affected_objects": [name or client.get("display_name") or client_id],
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


@dataclass
class _ConsentObservations:
    events: dict[str, dict[str, Any]] = field(default_factory=dict)
    permissions: set[str] = field(default_factory=set)
    app_ids: set[str] = field(default_factory=set)


@register
def consent_granted_recent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    from .. import findings as core

    changes, _ = _recent_consents(snapshot, now, window_days)
    if not changes:
        return []
    risky = _folded_high_scopes()
    observations: dict[tuple[str, str], _ConsentObservations] = {}
    for event, grant in changes:
        key = (event["id"], grant["service_principal_id"])
        if key not in observations:
            observations[key] = _ConsentObservations()
        held = observations[key]
        evidence_key = str(event.get("key") or event["id"])
        held.events.setdefault(evidence_key, event)
        held.permissions.update(grant["permission_names"])
        if grant.get("app_id"):
            held.app_ids.add(grant["app_id"])

    findings = []
    for (event_id, principal_id), held in observations.items():
        scope_names = sorted(held.permissions)
        high_risk = [name for name in scope_names if name.casefold() in risky]
        event, *other_events = (held.events[key] for key in sorted(held.events))
        returned = {
            "state": "read",
            "service_principal_id": principal_id,
            "permission_names": scope_names,
            "high_risk_scopes": high_risk,
        }
        if len(held.app_ids) == 1:
            returned["app_id"], = held.app_ids
        result = finding(
            finding_id=f"breach:consent_granted_recent:{event_id}:{principal_id}",
            rule_id=RECENT_RULE_ID,
            severity="high" if high_risk else "medium",
            title="Application consent granted inside the breach window",
            collector="security",
            section=SECTION,
            record={key: event[key] for key in ("id", "key", "activity_time") if key in event},
            affected=[principal_id],
            returned_value=returned,
        )
        for other in other_events:
            result["evidence_refs"].extend(core._normalized_evidence_refs(SECTION, other, "security"))
        findings.append(result)
    return findings
