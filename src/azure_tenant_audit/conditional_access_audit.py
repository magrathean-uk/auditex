"""Project Entra Conditional Access audit events onto policy and exclusion IDs before storage."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

# The Entra reference lists “Update Conditional Access policy”:
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities#conditional-access
# The on-wire spelling below is the one Microsoft Sentinel matches case-sensitively:
# https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/Conditional%20Access%20-%20A%20Conditional%20Access%20usergrouprole%20exclusion%20has%20changed.yaml
CA_UPDATE_ACTIVITY = "Update conditional access policy"
_POLICY_PROPERTY = "ConditionalAccessPolicy"
_EXCLUSION_FIELDS = ("excludeUsers", "excludeGroups", "excludeRoles")
# The older selector for every guest, in excludeUsers; also the name for a guest scope that lists no types.
ALL_GUESTS = "GuestsOrExternalUsers"
_GUEST_SCOPE = "excludeGuestsOrExternalUsers"
# https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessguestsorexternalusers?view=graph-rest-1.0
_GUEST_TYPES = frozenset({
    ALL_GUESTS.lower(), "internalguest", "b2bcollaborationguest", "b2bcollaborationmember", "b2bdirectconnectuser",
    "otherexternaluser", "serviceprovider", "none",
})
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


def _guest_types(values: Any) -> set[str]:
    if not isinstance(values, list):
        raise ValueError("expected a guest type list")
    types = {value.strip().lower() if isinstance(value, str) else "" for value in values}
    if not types <= _GUEST_TYPES:
        raise ValueError("unknown guest type")
    return types


def _policy_guests(users: Mapping[str, Any]) -> set[str]:
    """Guest types a policy excludes. The scope is an object, so a policy without one leaves it out or writes null."""
    listed = users.get("excludeUsers")
    selected = {ALL_GUESTS.lower()} if isinstance(listed, list) and ALL_GUESTS in listed else set()
    scope = users.get(_GUEST_SCOPE)
    if scope is None:
        return selected
    if not isinstance(scope, dict):
        raise ValueError("unreadable guest scope")
    types, tenants = scope.get("guestOrExternalUserTypes"), scope.get("externalTenants")
    if isinstance(types, str):
        types = types.split(",")
    if not types:
        return selected | ({ALL_GUESTS.lower()} if tenants else set())
    return selected | (_guest_types(types) - {"none"})


def _policy_users(value: Any, policy_id: str) -> dict[str, Any]:
    policy = json.loads(value, object_pairs_hook=_unique_keys) if isinstance(value, str) else None
    if not isinstance(policy, dict) or ("id" in policy and _object_id(policy["id"]) != policy_id):
        raise ValueError("unreadable or mismatched policy")
    # Microsoft documents full old/new policy JSON under targetResources[].modifiedProperties:
    # https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-policy-changes-audit-log#reading-the-values
    conditions = policy.get("conditions")
    users = conditions.get("users") if isinstance(conditions, dict) else None
    if not isinstance(users, dict):
        raise ValueError("unreadable user conditions")
    return users


def _policy_exclusions(users: Mapping[str, Any]) -> dict[str, set[str]]:
    exclusions = {}
    for field in _EXCLUSION_FIELDS:
        if field in users:
            values = users[field]
            if field == "excludeUsers" and isinstance(values, list):
                # This documented scope selector is not a principal ID.
                values = [value for value in values if value != ALL_GUESTS]
            exclusions[field] = _ids(values)
    return exclusions


def _saved_ids(diff: Any) -> tuple[set[str], set[str]]:
    if not isinstance(diff, Mapping) or diff.get("state") != "read":
        raise ValueError("unreadable saved diff")
    return _ids(diff.get("old_excluded_ids")), _ids(diff.get("new_excluded_ids"))


def _saved_guests(diff: Any) -> tuple[set[str], set[str]]:
    fields = ("old_excluded_guest_types", "new_excluded_guest_types")
    if not isinstance(diff, Mapping) or diff.get("state") != "read":
        raise ValueError("unreadable saved diff")
    if not any(field in diff for field in fields):
        return set(), set()
    old, new = (_guest_types(diff.get(field)) for field in fields)
    return old, new


def added_exclusions(diff: Any) -> set[str]:
    """The object ids and guest types an update added, each only when both of its saved lists can be read."""
    added: set[str] = set()
    for read in (_saved_ids, _saved_guests):
        try:
            old, new = read(diff)
        except ValueError:
            continue
        # A policy that excluded every guest already excluded each type it now names.
        added |= set() if ALL_GUESTS.lower() in old else new - old
    return added


def _read_diff(target: Mapping[str, Any], policy_id: str) -> dict[str, Any]:
    if "modifiedProperties" not in target:
        # A stored row re-enters on offline replay, normalisation and raw writes. Validate its projected fields too.
        saved = target.get("ca_exclusion_diff")
        return _diff_fields(_saved_ids(saved), lambda: _saved_guests(saved))
    properties = target["modifiedProperties"]
    if not isinstance(properties, list):
        raise ValueError("unreadable modified properties")
    matches = [prop for prop in properties if isinstance(prop, Mapping) and prop.get("displayName") == _POLICY_PROPERTY]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous policy property")
    users = [_policy_users(matches[0].get(side), policy_id) for side in ("oldValue", "newValue")]
    old, new = (_policy_exclusions(item) for item in users)
    if not old or old.keys() != new.keys():
        # An omitted list on just one side does not establish that it was empty.
        raise ValueError("incomplete policy exclusion lists")
    return _diff_fields(
        (set().union(*old.values()), set().union(*new.values())),
        lambda: (_policy_guests(users[0]), _policy_guests(users[1])),
    )


def _diff_fields(ids: tuple[set[str], set[str]], read_guests: Callable[[], tuple[set[str], set[str]]]) -> dict[str, Any]:
    """The stored diff. An unreadable guest scope leaves its own fields out and keeps the ID lists."""
    diff: dict[str, Any] = {"state": "read", "old_excluded_ids": sorted(ids[0]), "new_excluded_ids": sorted(ids[1])}
    try:
        old, new = read_guests()
    except ValueError:
        return diff
    if old or new:
        diff.update(old_excluded_guest_types=sorted(old), new_excluded_guest_types=sorted(new))
    return diff


def _minimise_target(target: Any) -> dict[str, Any]:
    diff: dict[str, Any] = {"state": "unparsable"}
    if not isinstance(target, Mapping) or (policy_id := _object_id(target.get("id"))) is None:
        return {"ca_exclusion_diff": diff}
    try:
        diff = _read_diff(target, policy_id)
    except (ValueError, RecursionError):
        pass
    return {"id": policy_id, "ca_exclusion_diff": diff}


def minimise_ca_audit_row(item: Mapping[str, Any]) -> dict[str, Any]:
    """Keep event metadata and per-target exclusion IDs and guest types. An unreadable diff keeps none of them."""
    targets = item.get("targetResources")
    return {
        **{key: item[key] for key in ("id", "activityDateTime", "category", "result") if isinstance(item.get(key), str)},
        "activityDisplayName": CA_UPDATE_ACTIVITY,
        "targetResources": [_minimise_target(target) for target in targets] if isinstance(targets, list) and targets
        else [_minimise_target(None)],
    }
