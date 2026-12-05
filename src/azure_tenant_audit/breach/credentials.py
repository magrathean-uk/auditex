"""Breach sweep rules for new credentials on applications and service principals (signal ``m365.app_credential``).

Reads ``application_credential_objects`` and ``service_principal_credential_objects`` (credential metadata only, never a
secret value), plus ``application_consents`` and ``role_assignments`` to decide whether an application is privileged.
A rule that needs the privilege evidence raises nothing when that evidence is absent: the report block reads the
signal as not assessed from its required sections, never as clear.
"""
from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from ..application_audit import (
    FIC_ACTIVITIES,
    application_audit_activity,
    directory_object_id,
    federated_credential_diff,
)
from ..attack_graph import (
    GRAPH_APP_ROLE_IDS,
    TIER0_GRAPH_PERMISSIONS,
    TIER0_ROLE_TEMPLATES,
)
from . import catalogue, register, register_coverage
from ._application_changes import SECTION, audited_changes
from ._build import finding, records

SIGNAL_ID = "m365.app_credential"
FIC_RULE_ID = "breach.federated_credential_added"
ROTATION_DAYS = 30


def _records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]]:
    return records(snapshot, section) or []


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _in_window(value: Any, now: datetime, window_days: int) -> bool:
    started = _time(value)
    return started is not None and now - timedelta(days=window_days) <= started <= now


def _parameters() -> dict[str, Any]:
    for signal in catalogue("m365"):
        if signal["id"] == SIGNAL_ID:
            return signal.get("parameters") or {}
    return {}


def _lower_set(values: Any) -> set[str]:
    return {str(value).strip().lower() for value in values or [] if str(value).strip()}


def _credentials(record: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for kind, key in (("password", "password_credentials"), ("key", "key_credentials")):
        for credential in record.get(key) or []:
            if isinstance(credential, dict):
                yield kind, credential


def _credential_key(credential: dict[str, Any]) -> str:
    return str(credential.get("key_id") or credential.get("start_date_time") or "unknown")


def _privileged_principals(snapshot: dict[str, Any]) -> dict[str, list[str]]:
    """Principal id -> the tier-0 Graph app roles and tenant-wide directory roles it holds."""
    held: dict[str, list[str]] = {}
    for consent in _records(snapshot, "application_consents"):
        if consent.get("source_name") != "servicePrincipalAppRoleAssignments":
            continue
        role = consent.get("app_role_value") or GRAPH_APP_ROLE_IDS.get(str(consent.get("app_role_id") or "").lower())
        if consent.get("principal_id") and isinstance(role, str) and role in TIER0_GRAPH_PERMISSIONS:
            held.setdefault(str(consent["principal_id"]), []).append(str(role))
    for assignment in _records(snapshot, "role_assignments"):
        template = TIER0_ROLE_TEMPLATES.get(str(assignment.get("role_definition_id") or "").lower())
        if template and assignment.get("principal_id") and assignment.get("directory_scope_id") in (None, "/"):
            held.setdefault(str(assignment["principal_id"]), []).append(template[0])
    return {principal: sorted(set(roles)) for principal, roles in held.items()}


def _privilege_evidence_present(snapshot: dict[str, Any]) -> bool:
    return bool(_records(snapshot, "application_consents") or _records(snapshot, "role_assignments"))


def _principals_by_app(snapshot: dict[str, Any]) -> dict[str, list[str]]:
    principals: dict[str, list[str]] = {}
    for principal in _records(snapshot, "service_principals"):
        if principal.get("app_id") and principal.get("id"):
            principals.setdefault(str(principal["app_id"]).lower(), []).append(str(principal["id"]))
    return principals


def _finding(
    snapshot_section: str,
    collector: str,
    record: dict[str, Any],
    credential_kind: str,
    credential: dict[str, Any],
    *,
    rule_id: str,
    severity: str,
    title: str,
    extra: dict[str, Any],
) -> dict[str, Any]:
    from .. import findings as core

    returned = {
        "credential_kind": credential_kind,
        "key_id": credential.get("key_id"),
        "key_display_name": credential.get("display_name"),
        "start_date_time": credential.get("start_date_time"),
        "end_date_time": credential.get("end_date_time"),
        **extra,
    }
    return core._finalize_finding(
        {
            "id": f"breach:{rule_id.split('.', 1)[1]}:{record.get('id')}:{_credential_key(credential)}",
            "rule_id": rule_id,
            "severity": severity,
            "category": "persistence",
            "title": title,
            "status": "open",
            "collector": collector,
            "affected_objects": [record.get("display_name") or record.get("id")],
            "evidence": {"object_id": record.get("id"), "app_id": record.get("app_id"), **returned},
            "returned_value": returned,
            "evidence_refs": core._normalized_evidence_refs(snapshot_section, record, collector),
            **core._metadata_for(rule_id),
        }
    )


def _first_party_hits(snapshot: dict[str, Any], now: datetime, window_days: int) -> list[tuple[dict[str, Any], str, dict[str, Any]]]:
    parameters = _parameters()
    microsoft = _lower_set(parameters.get("microsoft_tenant_ids"))
    exceptions = _lower_set(parameters.get("first_party_exceptions"))
    hits = []
    for record in _records(snapshot, "service_principal_credential_objects"):
        if str(record.get("app_owner_organization_id") or "").lower() not in microsoft:
            continue
        if str(record.get("app_id") or "").lower() in exceptions:
            continue
        for kind, credential in _credentials(record):
            # Microsoft-managed key credentials are normal on first-party principals; only a new one counts.
            if kind == "password" or _in_window(credential.get("start_date_time"), now, window_days):
                hits.append((record, kind, credential))
    return hits


@register
def first_party_sp_credential(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A Microsoft-owned service principal holds a password credential, or a key credential started in the window."""
    return [
        _finding(
            "service_principal_credential_objects",
            "app_credentials",
            record,
            kind,
            credential,
            rule_id="breach.first_party_sp_credential",
            severity="high",
            title="First-party Microsoft service principal holds a credential",
            extra={"app_owner_organization_id": record.get("app_owner_organization_id")},
        )
        for record, kind, credential in _first_party_hits(snapshot, now, window_days)
    ]


@register
def sp_credential_added(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A credential on the service principal object (not the application) started in the window.

    High when the principal holds a tier-0 role or app role, medium otherwise or when that cannot be told. A credential
    the first-party rule already raised is not raised twice. No credential is downgraded: nothing here proves a
    certificate is Microsoft-managed or used for token signing, so a SAML principal's X.509 pair keeps the normal severity.
    """
    raised = {(record.get("id"), _credential_key(credential)) for record, _kind, credential in _first_party_hits(snapshot, now, window_days)}
    privileged = _privileged_principals(snapshot)
    known = _privilege_evidence_present(snapshot)
    findings = []
    for record in _records(snapshot, "service_principal_credential_objects"):
        roles = privileged.get(str(record.get("id")), [])
        for kind, credential in _credentials(record):
            if not _in_window(credential.get("start_date_time"), now, window_days):
                continue
            if (record.get("id"), _credential_key(credential)) in raised:
                continue
            findings.append(
                _finding(
                    "service_principal_credential_objects",
                    "app_credentials",
                    record,
                    kind,
                    credential,
                    rule_id="breach.sp_credential_added",
                    severity="high" if roles else "medium",
                    title="Credential added to a service principal",
                    extra={"privileged": bool(roles) if known else None, "privileged_roles": roles},
                )
            )
    return findings


@register
def privileged_app_credential_added(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A credential on an application whose service principal holds a tier-0 role or Graph app role, started in the window.

    High, but medium when it looks like a rotation: another credential on the same application ends within 30 days
    either side of the new start. Nothing is raised when the privilege evidence (consents, role assignments) is absent.
    """
    privileged = _privileged_principals(snapshot)
    if not privileged:
        return []
    principals_by_app = _principals_by_app(snapshot)
    findings = []
    for record in _records(snapshot, "application_credential_objects"):
        roles = sorted({role for pid in principals_by_app.get(str(record.get("app_id") or "").lower(), []) for role in privileged.get(pid, [])})
        if not roles:
            continue
        credentials = list(_credentials(record))
        for kind, credential in credentials:
            started = _time(credential.get("start_date_time"))
            if started is None or not _in_window(credential.get("start_date_time"), now, window_days):
                continue
            rotation = any(
                other is not credential
                and (ended := _time(other.get("end_date_time"))) is not None
                and abs(ended - started) <= timedelta(days=ROTATION_DAYS)
                for _other_kind, other in credentials
            )
            findings.append(
                _finding(
                    "application_credential_objects",
                    "app_credentials",
                    record,
                    kind,
                    credential,
                    rule_id="breach.privileged_app_credential_added",
                    severity="medium" if rotation else "high",
                    title="Credential added to an application with tier-0 privileges",
                    extra={"privileged_roles": roles, "looks_like_rotation": rotation},
                )
            )
    return findings


def _project_fic(value: Any) -> dict[str, Any]:
    diff = federated_credential_diff(value)
    object_id = directory_object_id(value.get("object_id"))
    if object_id is None:
        raise ValueError("invalid application or service principal id")
    return {"object_id": object_id, **diff}


def _federated_changes(
    snapshot: dict[str, Any], now: datetime | None, window_days: int,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], str | None]:
    return audited_changes(
        snapshot, now=now, window_days=window_days, activities=FIC_ACTIVITIES,
        field="federated_credential_diffs", project=_project_fic,
    )


@register_coverage
def federated_credential_coverage(
    snapshot: dict[str, Any], *, now: datetime | None = None, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    _, gap = _federated_changes(snapshot, now, window_days)
    return ({FIC_RULE_ID: gap} if gap else {}), {}


@register
def federated_credential_added(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    changes, _ = _federated_changes(snapshot, now, window_days)
    if not changes:
        return []
    privileged = {key.lower(): roles for key, roles in _privileged_principals(snapshot).items()}
    principals = _principals_by_app(snapshot)
    app_ids_by_object: dict[str, set[str]] = {}
    for section in ("applications", "application_credential_objects"):
        for record in _records(snapshot, section):
            object_id = directory_object_id(record.get("id"))
            app_id = directory_object_id(record.get("app_id"))
            if object_id and app_id:
                app_ids_by_object.setdefault(object_id, set()).add(app_id)
    findings = {}
    for event, diff in changes:
        if diff["state"] != "read":
            continue
        object_id = diff["object_id"]
        is_app = application_audit_activity(event.get("activity_display_name")) == FIC_ACTIVITIES[0]
        app_ids = app_ids_by_object.get(object_id, set())
        principal_ids = [object_id]
        if is_app:
            principal_ids = principals.get(next(iter(app_ids)), []) if len(app_ids) == 1 else []
        roles = sorted({role for key in principal_ids for role in privileged.get(key.lower(), [])})
        old_ids = set(diff["old_credential_ids"])
        for credential in diff["new_credentials"]:
            credential_id = credential["federated_identity_id"]
            if credential_id in old_ids:
                continue
            finding_id = f"breach:federated_credential_added:{object_id}:{credential_id}"
            findings[finding_id] = finding(
                finding_id=finding_id,
                rule_id=FIC_RULE_ID,
                severity="high" if roles else "medium",
                title="Federated identity credential added inside the breach window",
                collector="security",
                section=SECTION,
                record={key: event[key] for key in ("id", "key", "activity_time") if key in event},
                affected=[object_id],
                returned_value={"object_id": object_id, **credential, "privileged_roles": roles},
            )
    return list(findings.values())
