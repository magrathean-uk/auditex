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

from ..attack_graph import (
    GRAPH_APP_ROLE_IDS,
    TIER0_GRAPH_PERMISSIONS,
    TIER0_ROLE_TEMPLATES,
)
from . import catalogue, register

SIGNAL_ID = "m365.app_credential"
ROTATION_DAYS = 30
# Microsoft-generated certificate on a service principal that is set up for SAML single sign-on.
SAML_SIGNING_NAME_PREFIX = "cn=microsoft azure federated sso certificate"
SAML_SSO_TAG = "windowsazureactivedirectorycustomsinglesignonapplication"


def _records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]]:
    rows = (snapshot.get(section) or {}).get("records") or []
    return [row for row in rows if isinstance(row, dict)]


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
        if consent.get("principal_id") and role in TIER0_GRAPH_PERMISSIONS:
            held.setdefault(str(consent["principal_id"]), []).append(str(role))
    for assignment in _records(snapshot, "role_assignments"):
        template = TIER0_ROLE_TEMPLATES.get(str(assignment.get("role_definition_id") or "").lower())
        if template and assignment.get("principal_id") and assignment.get("directory_scope_id") in (None, "/"):
            held.setdefault(str(assignment["principal_id"]), []).append(template[0])
    return {principal: sorted(set(roles)) for principal, roles in held.items()}


def _microsoft_saml_signing_certificate(record: dict[str, Any], kind: str, credential: dict[str, Any]) -> bool:
    """Whether a credential is the signing certificate Entra generates for SAML single sign-on.

    Every part must hold, so a name alone never passes: the principal carries the SAML SSO tag; the credential is an
    X.509 key credential (never a password) named with Microsoft's generated subject; and Entra wrote it as its
    certificate pair, a second X.509 key credential on the same principal with the same name and the same validity
    (the signing and verification halves of one generated certificate).
    """
    if kind != "key" or SAML_SSO_TAG not in _lower_set(record.get("tags")):
        return False

    def generated(item: dict[str, Any]) -> bool:
        return (
            str(item.get("type") or "").strip().lower() == "asymmetricx509cert"
            and str(item.get("display_name") or "").strip().lower().startswith(SAML_SIGNING_NAME_PREFIX)
            and _time(item.get("start_date_time")) is not None
            and _time(item.get("end_date_time")) is not None
        )

    if not generated(credential):
        return False
    shape = (credential.get("display_name"), credential.get("start_date_time"), credential.get("end_date_time"))
    return any(
        other is not credential
        and other_kind == "key"
        and generated(other)
        and (other.get("display_name"), other.get("start_date_time"), other.get("end_date_time")) == shape
        and other.get("key_id") != credential.get("key_id")
        for other_kind, other in _credentials(record)
    )


def _privilege_evidence_present(snapshot: dict[str, Any]) -> bool:
    return bool(_records(snapshot, "application_consents") or _records(snapshot, "role_assignments"))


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
    the first-party rule already raised is not raised twice. Only the verified Microsoft-generated SAML signing
    certificate of an SSO-configured principal (:func:`_microsoft_saml_signing_certificate`) is low, and only on a
    principal known to hold no tier-0 role: a password, a look-alike name or a tier-0 principal keeps its severity.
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
            saml = known and not roles and _microsoft_saml_signing_certificate(record, kind, credential)
            findings.append(
                _finding(
                    "service_principal_credential_objects",
                    "app_credentials",
                    record,
                    kind,
                    credential,
                    rule_id="breach.sp_credential_added",
                    severity="low" if saml else ("high" if roles else "medium"),
                    title="Credential added to a service principal",
                    extra={"privileged": bool(roles) if known else None, "privileged_roles": roles, "saml_signing_certificate": saml},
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
    principals_by_app: dict[str, list[str]] = {}
    for principal in _records(snapshot, "service_principals"):
        if principal.get("app_id") and principal.get("id"):
            principals_by_app.setdefault(str(principal["app_id"]).lower(), []).append(str(principal["id"]))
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
