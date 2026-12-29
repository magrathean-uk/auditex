"""Minimise Entra application audit diffs before raw writes and offline replay."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities#core-directory
# Microsoft matches the activity case-sensitively in ActivityDisplayName and names ConsentAction.Permissions:
# https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-compromised-malicious-app
# Sentinel reads the Scope field inside that property:
# https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/ConsentToApplicationDiscovery.yaml
CONSENT_ACTIVITY = "Consent to application"
_CONSENT_PROPERTY = "ConsentAction.Permissions"
# https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/AuditLogs/ServicePrincipalFederatedIdentityCredentialAdded.yaml
FIC_ACTIVITIES = ("Update application", "Update service principal")
_FIC_PROPERTY = "FederatedIdentityCredentials"
_UPDATED_PROPERTIES = "Included Updated Properties"
# Microsoft's reference writes the secrets activity with a hyphen; the log itself has an en dash and a trailing space:
# https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques/T1098.001/azure_ad_service_principal_credentials
# Both spellings are read, because the filter matches the name exactly.
SECRETS_ACTIVITY = "Update application - Certificates and secrets management"
SECRETS_ACTIVITY_LOGGED = "Update application \u2013 Certificates and secrets management "
SP_CREDENTIAL_ACTIVITY = "Add service principal credentials"
KEY_ACTIVITIES = (*FIC_ACTIVITIES, SECRETS_ACTIVITY, SECRETS_ACTIVITY_LOGGED, SP_CREDENTIAL_ACTIVITY)
# https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NewAppOrServicePrincipalCredential.yaml
_KEY_PROPERTY = "KeyDescription"


def _activity_key(value: str) -> str:
    return " ".join(value.replace("\u2013", "-").split()).casefold()


_ACTIVITY_NAMES = {
    _activity_key(name): name for name in (CONSENT_ACTIVITY, *FIC_ACTIVITIES, SECRETS_ACTIVITY, SP_CREDENTIAL_ACTIVITY)
}
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII | re.IGNORECASE)
_PERMISSION = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*", re.ASCII)
# One credential in KeyDescription: "[KeyIdentifier=<guid>,KeyType=Password,KeyUsage=Verify,DisplayName=<free text>]".
_KEY_ENTRY = re.compile(r"\[KeyIdentifier=([^,\]]*),\s*KeyType=([A-Za-z0-9]{1,40}),.*\]", re.DOTALL)
_KEY_TYPE = re.compile(r"[A-Za-z0-9]{1,40}", re.ASCII)
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def application_audit_activity(value: Any) -> str | None:
    """The pinned activity a logged name belongs to, whatever its case, dash or spacing; None for any other."""
    return _ACTIVITY_NAMES.get(_activity_key(value)) if isinstance(value, str) else None


def directory_object_id(value: Any) -> str | None:
    return value.lower() if isinstance(value, str) and _GUID.fullmatch(value) else None


def _properties(target: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    props = target.get("modifiedProperties")
    if not isinstance(props, list) or not props or not all(
        isinstance(prop, Mapping) and isinstance(prop.get("displayName"), str) and prop["displayName"].strip()
        for prop in props
    ):
        raise ValueError("unreadable modified properties")
    return props


def _matches(props: list[Mapping[str, Any]], name: str) -> list[Mapping[str, Any]]:
    return [prop for prop in props if prop["displayName"].casefold() == name.casefold()]


def _json(value: Any) -> Any:
    if not isinstance(value, str):
        raise ValueError("expected JSON text")
    return json.loads(value, object_pairs_hook=_unique_fields)


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = {name.casefold(): value for name, value in pairs}
    if len(fields) != len(pairs):
        raise ValueError("duplicate audit value field")
    return fields


def _permissions(values: Any) -> list[str]:
    if not isinstance(values, list) or not values or not all(
        isinstance(value, str) and len(value) <= 256 and _PERMISSION.fullmatch(value) for value in values
    ):
        raise ValueError("invalid permission names")
    return sorted(set(values))


def _consent_fields(value: Any) -> tuple[str, list[str]]:
    # The directory audit stores a JSON string with one or more textual old => new transitions.
    # Example (sanitised by its author): https://github.com/elastic/integrations/issues/13251
    payload = _json(value)
    if not isinstance(payload, str):
        raise ValueError("expected a consent transition")
    clients = set()
    permissions = []
    for transition in payload.rstrip().rstrip(";").split(";"):
        before, arrow, after = transition.strip().partition("=>")
        after = after.strip()
        if not arrow or not before.strip().startswith("[") or not before.strip().endswith("]"):
            raise ValueError("unreadable consent transition")
        if not after.startswith("[[") or not after.endswith("]]"):
            raise ValueError("unreadable consent grants")
        for grant in re.split(r"\]\s*,\s*\[", after[2:-2]):
            pairs = re.findall(r"(?:^|,)\s*(ClientId|Scope):\s*([^,\[\]]*)", grant, re.IGNORECASE)
            fields = {key.casefold(): field.strip() for key, field in pairs}
            if len(pairs) != 2 or len(fields) != 2:
                raise ValueError("missing or ambiguous consent fields")
            client_id = directory_object_id(fields.get("clientid"))
            if client_id is None:
                raise ValueError("invalid consent client id")
            clients.add(client_id)
            permissions.extend(_permissions(fields.get("scope", "").split()))
    if len(clients) != 1:
        raise ValueError("ambiguous consent client id")
    return clients.pop(), _permissions(permissions)


def consent_grant(value: Any) -> dict[str, Any]:
    """Validate and allowlist a projected consent entry read from a saved bundle."""
    if not isinstance(value, Mapping) or value.get("state") != "read":
        raise ValueError("unreadable consent grant")
    principal_id = directory_object_id(value.get("service_principal_id"))
    app_id = directory_object_id(value.get("app_id"))
    if principal_id is None or ("app_id" in value and app_id is None):
        raise ValueError("invalid consent application id")
    return {
        "state": "read",
        "service_principal_id": principal_id,
        **({"app_id": app_id} if app_id else {}),
        "permission_names": _permissions(value.get("permission_names")),
    }


def _consent_app_id(details: Any) -> str | None:
    app_ids = {
        directory_object_id(item.get("value")) for item in details
        if isinstance(item, Mapping) and item.get("key") == "AppId"
    } if isinstance(details, list) else set()
    return next(iter(app_ids)) if len(app_ids) == 1 else None


def _consent_target(target: Mapping[str, Any], app_id: str | None) -> dict[str, Any]:
    if "modifiedProperties" not in target:
        return consent_grant(target.get("consent_grant"))
    props = _matches(_properties(target), _CONSENT_PROPERTY)
    if len(props) != 1:
        raise ValueError("missing or ambiguous consent property")
    principal_id, names = _consent_fields(props[0].get("newValue"))
    target_type = target.get("type")
    if isinstance(target_type, str) and target_type.casefold() == "serviceprincipal":
        target_id = directory_object_id(target.get("id"))
        if target_id is None or target_id != principal_id:
            raise ValueError("consent client does not match its service principal")
    return consent_grant({
        "state": "read", "service_principal_id": principal_id, "permission_names": names,
        **({"app_id": app_id} if app_id else {}),
    })


def _host(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 253 or not value:
        return None
    return value if all(_DNS_LABEL.fullmatch(label) for label in value.split(".")) else None


def _issuer_host(value: Any) -> str | None:
    if not isinstance(value, str) or not value.isprintable() or any(char.isspace() for char in value):
        return None
    issuer = urlsplit(value)
    if issuer.scheme != "https" or issuer.username is not None:
        return None
    return _host(issuer.hostname)


def _credential_rows(value: Any, *, saved: bool) -> dict[str, str]:
    if not isinstance(value, list):
        raise ValueError("unreadable credential list")
    rows = {}
    for item in value:
        if not isinstance(item, Mapping):
            raise ValueError("unreadable credential")
        credential_id = directory_object_id(item.get("federated_identity_id" if saved else "id"))
        host = _host(item.get("issuer_host")) if saved else _issuer_host(item.get("issuer"))
        if credential_id is None or credential_id in rows or host is None:
            raise ValueError("unreadable or ambiguous credential")
        rows[credential_id] = host
    return rows


def _saved_credential_ids(value: Any) -> set[str]:
    if not isinstance(value, list) or not all(directory_object_id(item) for item in value):
        raise ValueError("unreadable old credential IDs")
    return {item.lower() for item in value}


def _credential_diff(old: set[str], new: dict[str, str]) -> dict[str, Any]:
    return {
        "state": "read", "old_credential_ids": sorted(old),
        "new_credentials": [{"federated_identity_id": key, "issuer_host": new[key]} for key in sorted(new)],
    }


def federated_credential_diff(value: Any) -> dict[str, Any]:
    """Validate and allowlist a projected credential diff read from a saved bundle."""
    if isinstance(value, Mapping) and value.get("state") == "no_change":
        return {"state": "no_change"}
    if not isinstance(value, Mapping) or value.get("state") != "read":
        raise ValueError("unreadable credential diff")
    return _credential_diff(
        _saved_credential_ids(value.get("old_credential_ids")),
        _credential_rows(value.get("new_credentials"), saved=True),
    )


def _changed_property(target: Mapping[str, Any], name: str) -> Mapping[str, Any] | None:
    """The one modified property of that name; None when the event did not change it."""
    props = _properties(target)
    matches = _matches(props, name)
    if not matches:
        # If Entra lists this property as updated but omits the diff, its contents are unknown.
        for summary in _matches(props, _UPDATED_PROPERTIES):
            value = _json(summary.get("newValue"))
            if not isinstance(value, str) or not value.strip() or name.casefold() in value.casefold():
                raise ValueError("missing credential diff")
        return None
    if len(matches) != 1:
        raise ValueError("ambiguous credential diff")
    return matches[0]


def _fic_target(target: Mapping[str, Any]) -> dict[str, Any]:
    if "modifiedProperties" not in target:
        return federated_credential_diff(target.get("federated_credential_diff"))
    changed = _changed_property(target, _FIC_PROPERTY)
    if changed is None:
        return {"state": "no_change"}
    old = _credential_rows(_json(changed.get("oldValue")), saved=False)
    new = _credential_rows(_json(changed.get("newValue")), saved=False)
    return _credential_diff(set(old), new)


def _logged_keys(value: Any) -> dict[str, str]:
    """Key id to key type from one side of a KeyDescription change; the display names are dropped.

    Graph documents a shared ID for a SAML signing certificate and its password. If both types are logged, keep the
    signing certificate type. Other conflicts leave the ID readable and the type unknown.
    """
    entries = _json(value)
    if not isinstance(entries, list):
        raise ValueError("unreadable key list")
    keys = {}
    for entry in entries:
        match = _KEY_ENTRY.fullmatch(entry.strip()) if isinstance(entry, str) else None
        key_id = directory_object_id(match[1].strip()) if match else None
        if key_id is None:
            raise ValueError("unreadable key")
        key_type = match[2]
        previous = keys.get(key_id, key_type)
        if previous != key_type:
            key_type = "X509CertAndPassword" if {previous, key_type} == {"Password", "X509CertAndPassword"} else "unknown"
        keys[key_id] = key_type
    return keys


def _key_diff(old: set[str], new: dict[str, str]) -> dict[str, Any]:
    return {
        "state": "read", "old_key_ids": sorted(old),
        "new_keys": [{"key_id": key, "key_type": new[key]} for key in sorted(new)],
    }


def key_credential_diff(value: Any) -> dict[str, Any]:
    """Validate and allowlist a projected secret or certificate diff read from a saved bundle."""
    if isinstance(value, Mapping) and value.get("state") == "no_change":
        return {"state": "no_change"}
    if not isinstance(value, Mapping) or value.get("state") != "read" or not isinstance(value.get("new_keys"), list):
        raise ValueError("unreadable key diff")
    new = {}
    for item in value["new_keys"]:
        key_id = directory_object_id(item.get("key_id")) if isinstance(item, Mapping) else None
        key_type = item.get("key_type") if isinstance(item, Mapping) else None
        if key_id is None or key_id in new or not isinstance(key_type, str) or not _KEY_TYPE.fullmatch(key_type):
            raise ValueError("unreadable or ambiguous key")
        new[key_id] = key_type
    return _key_diff(_saved_credential_ids(value.get("old_key_ids")), new)


def _key_target(target: Mapping[str, Any], activity: str) -> dict[str, Any]:
    if "modifiedProperties" not in target:
        return key_credential_diff(target.get("key_credential_diff"))
    changed = _changed_property(target, _KEY_PROPERTY)
    if changed is None:
        if activity not in FIC_ACTIVITIES:
            raise ValueError("a credential activity without its key change")
        return {"state": "no_change"}
    return _key_diff(set(_logged_keys(changed.get("oldValue"))), _logged_keys(changed.get("newValue")))


def _readable(project: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return project()
    except (ValueError, RecursionError):
        return {"state": "unparsable"}


def _minimise_target(target: Any, activity: str, app_id: str | None) -> dict[str, Any]:
    target = target if isinstance(target, Mapping) else {}
    target_id = directory_object_id(target.get("id"))
    if activity == CONSENT_ACTIVITY:
        grant = _readable(lambda: _consent_target(target, app_id))
        target_id = grant.get("service_principal_id", target_id)
        return {**({"id": target_id} if target_id else {}), "consent_grant": grant}
    if target_id is None:
        fic = keys = {"state": "unparsable"}
    else:
        fic, keys = _readable(lambda: _fic_target(target)), _readable(lambda: _key_target(target, activity))
    return {
        **({"id": target_id} if target_id else {}),
        **({"federated_credential_diff": fic} if activity in FIC_ACTIVITIES else {}),
        "key_credential_diff": keys,
    }


def minimise_application_audit_row(item: Mapping[str, Any], activity: str) -> dict[str, Any]:
    """Keep audit metadata and application IDs, permission names, or credential IDs, key types and issuer hosts."""
    targets = item.get("targetResources")
    target_rows = targets if isinstance(targets, list) and targets else [None]
    app_id = _consent_app_id(item.get("additionalDetails")) if activity == CONSENT_ACTIVITY else None
    return {
        **{key: item[key] for key in ("id", "activityDateTime", "category", "result") if isinstance(item.get(key), str)},
        "activityDisplayName": activity,
        "targetResources": [_minimise_target(target, activity, app_id) for target in target_rows],
    }
