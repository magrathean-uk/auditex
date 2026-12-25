"""Whether the tenant caps the lifetime of application passwords, read from the app management policies.

``MS.AAD.5.6v1`` judges the same policies, so its value rule answers here too and the report cannot contradict assess.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .value_rules import assess
from .value_rules.aad_pilot import ALL_APPS, _eval_entry

CAP_DAYS = 180
NOT_READ = "app_management_policy_not_read"
_SCOPES = {"applicationRestrictions": "ApplicationRestrictions", "servicePrincipalRestrictions": "ServicePrincipalRestrictions"}
_FIELDS = {"restrictionType": "RestrictionType", "state": "State", "maxLifetime": "MaxLifetime",
           "restrictForAppsCreatedAfterDateTime": "RestrictForAppsCreatedAfterDateTime"}
_DAYS = re.compile(r"P(\d+)D")
# What says that a section is not all there: the marks for which ``auditex assess`` withholds it.
_INCOMPLETE = ("error", "error_class", "resolver_error", "collection_truncated", "bounded_sample", "@odata.nextLink",
               "truncation_reason", "incomplete", "partial")
_ADDITION_UNKNOWN = "password_addition_not_readable"


class _Unreadable(ValueError):
    pass


def _blank(value: Any) -> bool:
    if isinstance(value, (dict, list)):
        return all(_blank(child) for child in (value.values() if isinstance(value, dict) else value))
    return value is None or value == ""


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _whole(value: Any) -> bool:
    """No mark of a failed or cut read at any depth."""
    if isinstance(value, list):
        return all(_whole(child) for child in value)
    if not isinstance(value, dict):
        return True
    return (not any(value.get(mark) for mark in _INCOMPLETE) and value.get("complete", True) is True
            and all(value.get(mark, "collected") == "collected" for mark in ("read_state", "collection_status"))
            and all(_whole(child) for child in value.values()))


def _rows(payload: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    section = payload.get(name)
    # A list that is kept in chunks holds only a sample here.
    if (not isinstance(section, dict) or not _whole(section) or section.get("chunk_files") or section.get("sample_truncated")
            or section.get("status", "ok") not in {"ok", "success", "collected"}):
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
        policy_id, ids = row.get("policyId"), row.get("appliesTo")
        # A policy that is listed twice could name an application in one row and none in the other.
        if not _text(policy_id) or policy_id in targets or row.get("appliesToTruncated") is not False:
            raise _Unreadable("policyId")
        if not isinstance(ids, list) or any(not isinstance(item, dict) or not _text(item.get("id")) for item in ids):
            raise _Unreadable("appliesTo")
        targets[policy_id] = [{"Id": item["id"]} for item in ids]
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


def _entries(sections: Mapping[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    scopes = [row[name] for row in sections["default_app_management_policy"] for name in _SCOPES.values()]
    scopes += [row["Restrictions"] for row in sections["app_management_policies"]]
    return [entry for scope in scopes if scope for entry in scope["PasswordCredentials"]]


def _missing_whatever_blocks_passwords(sections: Mapping[str, list[dict[str, Any]]]) -> bool:
    """Whether a lifetime is missing even if each block of new passwords that could not be read is in force. Where no
    password can be added, none needs a lifetime."""
    blocked = deepcopy(dict(sections))
    for policy in blocked["app_management_policies"]:
        if type(policy["IsEnabled"]) is not bool:
            policy["IsEnabled"] = False
    for entry in _entries(blocked):
        if entry["RestrictionType"] == "passwordAddition" and _eval_entry(entry, None)[0] == "un":
            entry.update(State="enabled", RestrictForAppsCreatedAfterDateTime=ALL_APPS[-1])
    return assess("MS.AAD.5.6v1", blocked)["cell"] == "entry_missing"


def _met_only_by_181_days(sections: Mapping[str, list[dict[str, Any]]]) -> bool:
    """Whether the rule is met only because it accepts 181 days. It is asked again with a day more in place of 181, so that
    a limit it does not count (switched off, for no application, or where no password can be added) counts here no more."""
    stricter = deepcopy(dict(sections))
    for entry in _entries(stricter):
        if (days := _DAYS.fullmatch(str(entry.get("MaxLifetime")))) and int(days.group(1)) == CAP_DAYS + 1:
            entry["MaxLifetime"] = f"P{CAP_DAYS + 2}D"
    return assess("MS.AAD.5.6v1", stricter)["verdict"] != "met"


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
        if _missing_whatever_blocks_passwords(sections):
            return {"lifetime_cap": "not_capped", "lifetime_cap_reason": "restriction_missing"}
        return {"lifetime_cap": "unknown", "lifetime_cap_reason": _ADDITION_UNKNOWN}
    if verdict == "met" and _met_only_by_181_days(sections):
        # CISA has administrators enter 181 days and accepts it; for CIS that is not settled.
        return {"lifetime_cap": "unknown", "lifetime_cap_reason": "limit_of_181_days"}
    return {"lifetime_cap": "capped" if verdict == "met" else "unknown", "lifetime_cap_reason": reason}
