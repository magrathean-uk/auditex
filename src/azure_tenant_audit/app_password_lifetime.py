"""Whether the tenant caps the lifetime of application passwords, read from the app management policies.

``MS.AAD.5.6v1`` judges the same policies, so its value rule answers here too and the report cannot contradict assess.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from .value_rules import assess

CAP_DAYS = 180
NOT_READ = "app_management_policy_not_read"
_SCOPES = {"applicationRestrictions": "ApplicationRestrictions", "servicePrincipalRestrictions": "ServicePrincipalRestrictions"}
_FIELDS = {"restrictionType": "RestrictionType", "state": "State", "maxLifetime": "MaxLifetime",
           "restrictForAppsCreatedAfterDateTime": "RestrictForAppsCreatedAfterDateTime"}
_DAYS = re.compile(r"P(\d+)D")


class _Unreadable(ValueError):
    pass


def _blank(value: Any) -> bool:
    if isinstance(value, (dict, list)):
        return all(_blank(child) for child in (value.values() if isinstance(value, dict) else value))
    return value is None or value == ""


def _rows(payload: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    section = payload.get(name)
    if (not isinstance(section, dict) or section.get("error") or section.get("status") not in (None, "ok")
            or section.get("collection_truncated")):
        raise _Unreadable(name)
    rows = section["value"] if "value" in section else [{key: value for key, value in section.items() if key != "status"}]
    if not isinstance(rows, list) or any(not isinstance(row, dict) or not row for row in rows):
        raise _Unreadable(name)
    return rows


def _scope(value: Any, targets: list[dict[str, Any]] | None = None, *, enforced: bool = True) -> dict[str, Any] | None:
    """The password restrictions of one scope as the value rule reads them, or None when Graph returned none."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise _Unreadable("restrictions")
    rows = value.get("passwordCredentials")
    if rows is None:
        return None
    if not isinstance(rows, list):
        raise _Unreadable("passwordCredentials")
    for row in rows:
        # A restriction of no known kind could be the cap.
        if not isinstance(row, dict) or not isinstance(row.get("restrictionType"), str) or row["restrictionType"] in {"", "unknownFutureValue"}:
            raise _Unreadable("restrictionType")
        if enforced and row.get("state") != "disabled" and not _blank(row.get("excludeActors")):
            raise _Unreadable("excludeActors")
    return {"PasswordCredentials": [
        {**{name: row[key] for key, name in _FIELDS.items() if key in row}, **({} if targets is None else {"AppliesTo": targets})}
        for row in rows]}


def _sections(payload: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    targets: dict[Any, list[dict[str, Any]]] = {}
    policies = _rows(payload, "appManagementPolicies")
    for row in _rows(payload, "appManagementPolicyAppliesTo") if policies else ():
        ids = row.get("appliesTo")
        if row.get("appliesToTruncated") is not False or not isinstance(ids, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("id"), str) for item in ids
        ):
            raise _Unreadable("appliesTo")
        targets[row.get("policyId")] = [{"Id": item["id"]} for item in ids]
    if any(row.get("id") not in targets for row in policies):
        raise _Unreadable("appliesTo")
    return {
        "default_app_management_policy": [
            {"IsEnabled": row.get("isEnabled"), **{name: _scope(row.get(key)) for key, name in _SCOPES.items()}}
            for row in _rows(payload, "defaultAppManagementPolicy")],
        "app_management_policies": [
            {"IsEnabled": row.get("isEnabled"),
             "Restrictions": _scope(row.get("restrictions"), targets[row["id"]], enforced=row.get("isEnabled") is not False)}
            for row in policies],
    }


def _longest_cap(sections: Mapping[str, list[dict[str, Any]]]) -> int:
    scopes = [row[name] for row in sections["default_app_management_policy"] for name in _SCOPES.values()]
    scopes += [row["Restrictions"] for row in sections["app_management_policies"]]
    entries = [entry for scope in scopes if scope for entry in scope["PasswordCredentials"] if entry["RestrictionType"] == "passwordLifetime"]
    days = [_DAYS.fullmatch(str(entry.get("MaxLifetime"))) for entry in entries]
    return max((int(match.group(1)) for match in days if match), default=0)


def password_lifetime_cap(payload: Mapping[str, Any]) -> dict[str, str]:
    """``lifetime_cap`` (``capped``, ``not_capped`` or ``unknown``) and why."""
    try:
        sections = _sections(payload)
    except _Unreadable:
        return {"lifetime_cap": "unknown", "lifetime_cap_reason": NOT_READ}
    answer = assess("MS.AAD.5.6v1", sections)
    verdict, reason = answer["verdict"], str(answer["cell"])
    default = sections["default_app_management_policy"]
    if verdict == "not_met":
        off = default[0]["IsEnabled"] is False
        return {"lifetime_cap": "not_capped", "lifetime_cap_reason": "policy_switched_off" if off else reason}
    if reason == "entry_missing" and all(default[0][name] for name in _SCOPES.values()):
        # Graph returned both lists, and at least one holds no lifetime restriction.
        return {"lifetime_cap": "not_capped", "lifetime_cap_reason": "restriction_missing"}
    if verdict == "met" and _longest_cap(sections) > CAP_DAYS:
        # CISA has administrators enter 181 days and accepts it; for CIS that is not settled.
        return {"lifetime_cap": "unknown", "lifetime_cap_reason": "limit_of_181_days"}
    return {"lifetime_cap": "capped" if verdict == "met" else "unknown", "lifetime_cap_reason": reason}
