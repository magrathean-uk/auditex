"""Breach sweep rules for new credentials on applications and service principals (signal ``m365.app_credential``).

Reads ``application_credential_objects`` and ``service_principal_credential_objects`` (credential metadata only, never a
secret value), plus ``application_consents`` and ``role_assignments`` to decide whether an application is privileged.
A rule that needs the privilege evidence raises nothing when that evidence is absent: the report block reads the
signal as not assessed from its required sections, never as clear.

A credential's start date is not the day it was added: a certificate brings its own, and a caller can set one for a
secret. The start date is therefore one source and the directory audit log the other. A start date that cannot be
judged leaves its rule partial.
"""
from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from ..application_audit import (
    FIC_ACTIVITIES,
    KEY_ACTIVITIES,
    application_audit_activity,
    directory_object_id,
    federated_credential_diff,
    key_credential_diff,
)
from ..attack_graph import (
    GRAPH_APP_ROLE_IDS,
    TIER0_GRAPH_PERMISSIONS,
    TIER0_ROLE_TEMPLATES,
)
from . import catalogue, register, register_coverage
from ._application_changes import SECTION, audited_changes
from ._build import finding, records
from .consent import app_role_name

SIGNAL_ID = "m365.app_credential"
FIRST_PARTY_RULE_ID = "breach.first_party_sp_credential"
SP_RULE_ID = "breach.sp_credential_added"
PRIVILEGED_APP_RULE_ID = "breach.privileged_app_credential_added"
APP_RULE_ID = "breach.app_credential_added"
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


def _app_roles(record: dict[str, Any], held: dict[str, list[str]], principals_by_app: dict[str, list[str]]) -> list[str]:
    """What the service principals of an application hold, from a map of principal id to names."""
    principals = principals_by_app.get(str(record.get("app_id") or "").lower(), [])
    return sorted({name for principal in principals for name in held.get(principal, [])})


def _application_permissions(snapshot: dict[str, Any]) -> dict[str, list[str]]:
    """Principal id -> the application permissions it holds, by name where the name is known and by id where not."""
    held: dict[str, set[str]] = {}
    for consent in _records(snapshot, "application_consents"):
        if consent.get("source_name") == "servicePrincipalAppRoleAssignments" and consent.get("principal_id"):
            name = app_role_name(consent) or consent.get("app_role_id")
            if name:
                held.setdefault(str(consent["principal_id"]), set()).add(str(name))
    return {principal: sorted(names) for principal, names in held.items()}


def _looks_like_rotation(credentials: list[tuple[str, dict[str, Any]]], credential: dict[str, Any], started: datetime) -> bool:
    """Another credential on the same application ends within 30 days either side of the new one's start."""
    return any(
        other is not credential
        and (ended := _time(other.get("end_date_time"))) is not None
        and abs(ended - started) <= timedelta(days=ROTATION_DAYS)
        for _kind, other in credentials
    )


def _app_ids_by_object(snapshot: dict[str, Any]) -> dict[str, set[str]]:
    app_ids: dict[str, set[str]] = {}
    for section in ("applications", "application_credential_objects"):
        for record in _records(snapshot, section):
            object_id = directory_object_id(record.get("id"))
            app_id = directory_object_id(record.get("app_id"))
            if object_id and app_id:
                app_ids.setdefault(object_id, set()).add(app_id)
    return app_ids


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
        roles = _app_roles(record, privileged, principals_by_app)
        if not roles:
            continue
        credentials = list(_credentials(record))
        for kind, credential in credentials:
            started = _time(credential.get("start_date_time"))
            if started is None or not _in_window(credential.get("start_date_time"), now, window_days):
                continue
            rotation = _looks_like_rotation(credentials, credential, started)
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


def _project_key(value: Any) -> dict[str, Any]:
    diff = key_credential_diff(value)
    object_id = directory_object_id(value.get("object_id"))
    if object_id is None:
        raise ValueError("invalid application or service principal id")
    return {"object_id": object_id, **diff}


def _key_changes(
    snapshot: dict[str, Any], now: datetime | None, window_days: int,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], str | None]:
    return audited_changes(
        snapshot, now=now, window_days=window_days, activities=KEY_ACTIVITIES,
        field="key_credential_diffs", project=_project_key,
    )


@register_coverage
def credential_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    """Rules that judged less than they should: the audit log not read in full, or a credential whose start date is
    missing, unreadable or after ``now``, so that its rule cannot tell whether it is new."""
    _, gap = _key_changes(snapshot, now, window_days)
    partials = {}
    microsoft = _lower_set(_parameters().get("microsoft_tenant_ids"))
    privileged, principals_by_app = _privileged_principals(snapshot), _principals_by_app(snapshot)
    for section in ("application_credential_objects", "service_principal_credential_objects"):
        for record in _records(snapshot, section):
            if all((started := _time(credential.get("start_date_time"))) is not None and started <= now
                   for _kind, credential in _credentials(record)):
                continue
            if section == "application_credential_objects":
                rule_id = PRIVILEGED_APP_RULE_ID if _app_roles(record, privileged, principals_by_app) else APP_RULE_ID
            elif str(record.get("app_owner_organization_id") or "").lower() in microsoft:
                rule_id = FIRST_PARTY_RULE_ID
            else:
                rule_id = SP_RULE_ID
            partials[rule_id] = "credential_start_unusable"
    return ({APP_RULE_ID: gap} if gap else {}), partials


def _started_credentials(snapshot: dict[str, Any], now: datetime, window_days: int) -> set[tuple[str, str]]:
    """(object id, key id) of every credential the rules that read start dates raise."""
    raised = {
        (str(record.get("id")).lower(), str(credential.get("key_id")).lower())
        for record, _kind, credential in _first_party_hits(snapshot, now, window_days)
    }
    for section in ("application_credential_objects", "service_principal_credential_objects"):
        for record in _records(snapshot, section):
            raised.update(
                (str(record.get("id")).lower(), str(credential.get("key_id")).lower())
                for _kind, credential in _credentials(record)
                if _in_window(credential.get("start_date_time"), now, window_days)
            )
    return raised


@register
def app_credential_added(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A new credential the rules above do not raise.

    From the start date: one on an application with no tier-0 role, or whose privileges were not read. Medium, but low
    when it looks like a rotation. From the audit log: one added in the window to an application or a service principal
    although its start date lies outside it. High when the principal is Microsoft's own or holds a tier-0 role, else
    medium.
    """
    privileged, principals_by_app = _privileged_principals(snapshot), _principals_by_app(snapshot)
    permissions = _application_permissions(snapshot)
    known = _privilege_evidence_present(snapshot)
    findings = []
    for record in _records(snapshot, "application_credential_objects"):
        if _app_roles(record, privileged, principals_by_app):
            continue
        credentials = list(_credentials(record))
        for kind, credential in credentials:
            if not _in_window(credential.get("start_date_time"), now, window_days):
                continue
            rotation = _looks_like_rotation(credentials, credential, _time(credential["start_date_time"]))
            findings.append(
                _finding(
                    "application_credential_objects",
                    "app_credentials",
                    record,
                    kind,
                    credential,
                    rule_id=APP_RULE_ID,
                    severity="low" if rotation else "medium",
                    title="Credential added to an application",
                    extra={
                        "privileged": False if known else None,
                        "application_permissions": _app_roles(record, permissions, principals_by_app),
                        "looks_like_rotation": rotation,
                    },
                )
            )
    return [*findings, *_audited_credentials(snapshot, now, window_days, privileged, permissions, principals_by_app)]


def _audited_credentials(
    snapshot: dict[str, Any], now: datetime, window_days: int, privileged: dict[str, list[str]],
    permissions: dict[str, list[str]], principals_by_app: dict[str, list[str]],
) -> list[dict[str, Any]]:
    changes, _ = _key_changes(snapshot, now, window_days)
    if not changes:
        return []
    raised = _started_credentials(snapshot, now, window_days)
    microsoft = _lower_set(_parameters().get("microsoft_tenant_ids"))
    app_ids_by_object = _app_ids_by_object(snapshot)
    owners = {
        str(record.get("id")).lower(): record
        for section in ("application_credential_objects", "service_principal_credential_objects")
        for record in _records(snapshot, section) if record.get("id")
    }
    privileged = {key.lower(): roles for key, roles in privileged.items()}
    permissions = {key.lower(): names for key, names in permissions.items()}
    findings = {}
    for event, diff in changes:
        if diff["state"] != "read":
            continue
        object_id = diff["object_id"]
        owner = owners.get(object_id, {})
        held = {str(credential.get("key_id")).lower(): credential for _kind, credential in _credentials(owner)}
        principal_ids = {object_id}
        for app_id in app_ids_by_object.get(object_id, set()):
            principal_ids.update(principal.lower() for principal in principals_by_app.get(app_id, []))
        roles = sorted({role for key in principal_ids for role in privileged.get(key, [])})
        first_party = str(owner.get("app_owner_organization_id") or "").lower() in microsoft
        for key in diff["new_keys"]:
            key_id = key["key_id"]
            if key_id in diff["old_key_ids"] or (object_id, key_id) in raised:
                continue
            finding_id = f"breach:app_credential_added:{object_id}:{key_id}"
            findings[finding_id] = finding(
                finding_id=finding_id,
                rule_id=APP_RULE_ID,
                severity="high" if roles or first_party else "medium",
                title="Credential added inside the breach window, though its start date does not show it",
                collector="security",
                section=SECTION,
                record={name: event[name] for name in ("id", "key", "activity_time") if name in event},
                affected=[owner.get("display_name") or object_id],
                returned_value={
                    "object_id": object_id,
                    **key,
                    # None when the object itself was not read, so whether the credential is still there is not known.
                    "still_present": key_id in held if owner else None,
                    "start_date_time": held.get(key_id, {}).get("start_date_time"),
                    "privileged_roles": roles,
                    "application_permissions": sorted({name for pid in principal_ids for name in permissions.get(pid, [])}),
                },
            )
    return list(findings.values())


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
    app_ids_by_object = _app_ids_by_object(snapshot)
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
