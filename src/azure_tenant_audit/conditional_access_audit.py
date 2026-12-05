"""Project Entra Conditional Access audit events onto policy and exclusion IDs before storage."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

# The Entra reference lists “Update Conditional Access policy”:
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities#conditional-access
# The on-wire spelling below is the one Microsoft Sentinel matches case-sensitively:
# https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/Conditional%20Access%20-%20A%20Conditional%20Access%20usergrouprole%20exclusion%20has%20changed.yaml
CA_UPDATE_ACTIVITY = "Update conditional access policy"
_POLICY_PROPERTY = "ConditionalAccessPolicy"
_EXCLUSION_FIELDS = ("excludeUsers", "excludeGroups", "excludeRoles")
_OBJECT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE | re.ASCII)


def is_ca_update(activity: Any) -> bool:
    return isinstance(activity, str) and activity.casefold() == CA_UPDATE_ACTIVITY.casefold()


def _object_id(value: Any) -> str | None:
    return value.lower() if isinstance(value, str) and _OBJECT_ID.fullmatch(value) else None


def _ids(values: Any) -> set[str]:
    if not isinstance(values, list):
        raise ValueError("expected an exclusion ID list")
    ids: set[str] = set()
    for value in values:
        if (object_id := _object_id(value)) is None:
            raise ValueError("invalid exclusion ID")
        ids.add(object_id)
    return ids


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate policy key")
    return obj


def _policy_exclusions(value: Any, policy_id: str) -> dict[str, set[str]]:
    policy = json.loads(value, object_pairs_hook=_unique_keys) if isinstance(value, str) else None
    if not isinstance(policy, dict) or ("id" in policy and _object_id(policy["id"]) != policy_id):
        raise ValueError("unreadable or mismatched policy")
    # Microsoft documents full old/new policy JSON under targetResources[].modifiedProperties:
    # https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-policy-changes-audit-log#reading-the-values
    conditions = policy.get("conditions")
    users = conditions.get("users") if isinstance(conditions, dict) else None
    if not isinstance(users, dict):
        raise ValueError("unreadable user conditions")
    exclusions = {}
    for field in _EXCLUSION_FIELDS:
        if field in users:
            values = users[field]
            if field == "excludeUsers" and isinstance(values, list):
                # This documented scope selector is not a principal ID.
                values = [value for value in values if value != "GuestsOrExternalUsers"]
            exclusions[field] = _ids(values)
    return exclusions


def _saved_ids(diff: Any) -> tuple[set[str], set[str]]:
    if not isinstance(diff, Mapping) or diff.get("state") != "read":
        raise ValueError("unreadable saved diff")
    return _ids(diff.get("old_excluded_ids")), _ids(diff.get("new_excluded_ids"))


def added_exclusion_ids(diff: Any) -> set[str]:
    """Return the additions only when both saved ID lists can be read."""
    try:
        old, new = _saved_ids(diff)
    except ValueError:
        return set()
    return new - old


def _read_diff(target: Mapping[str, Any], policy_id: str) -> tuple[set[str], set[str]]:
    if "modifiedProperties" not in target:
        # A stored row re-enters on offline replay, normalisation and raw writes. Validate its projected fields too.
        return _saved_ids(target.get("ca_exclusion_diff"))
    properties = target["modifiedProperties"]
    if not isinstance(properties, list):
        raise ValueError("unreadable modified properties")
    matches = [prop for prop in properties if isinstance(prop, Mapping) and prop.get("displayName") == _POLICY_PROPERTY]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous policy property")
    prop = matches[0]
    old = _policy_exclusions(prop.get("oldValue"), policy_id)
    new = _policy_exclusions(prop.get("newValue"), policy_id)
    if not old or old.keys() != new.keys():
        # An omitted list on just one side does not establish that it was empty.
        raise ValueError("incomplete policy exclusion lists")
    return set().union(*old.values()), set().union(*new.values())


def _minimise_target(target: Any) -> dict[str, Any]:
    diff: dict[str, Any] = {"state": "unparsable"}
    if not isinstance(target, Mapping) or (policy_id := _object_id(target.get("id"))) is None:
        return {"ca_exclusion_diff": diff}
    try:
        old, new = _read_diff(target, policy_id)
    except (ValueError, RecursionError):
        pass
    else:
        diff = {"state": "read", "old_excluded_ids": sorted(old), "new_excluded_ids": sorted(new)}
    return {"id": policy_id, "ca_exclusion_diff": diff}


def minimise_ca_audit_row(item: Mapping[str, Any]) -> dict[str, Any]:
    """Keep event metadata and per-target exclusion IDs. An unreadable diff keeps neither ID list."""
    targets = item.get("targetResources")
    return {
        **{key: item[key] for key in ("id", "activityDateTime", "category", "result") if isinstance(item.get(key), str)},
        "activityDisplayName": CA_UPDATE_ACTIVITY,
        "targetResources": [_minimise_target(target) for target in targets] if isinstance(targets, list) and targets
        else [_minimise_target(None)],
    }
