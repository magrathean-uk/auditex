"""Power Platform value rules (spec v3.9, section 3.5).

Read the in-memory ScubaGear-shaped rule sections. Empty reads and malformed
policies remain distinct from successful reads with no policy. Records contain
only catalogue text and section names, never environment or tenant values.
"""
from __future__ import annotations

from collections.abc import Iterator

from .helpers import _list_state, _scan_bad_wins
from .record import _rec


def pp_flag(policy_id: str, row: dict, sections: dict) -> dict:
    def evaluate(item):
        value = item
        for key in row["params"]["path"]:
            if not isinstance(value, dict) or key not in value:
                return "unusable"
            value = value[key]
        if type(value) is not bool:
            return "unusable"
        return "clear" if value else "bad"

    return _scan_bad_wins(policy_id, row["params"], sections, evaluate, lambda item: True)


def _answer(policy_id: str, row: dict, cell: str, cited: list[str] | None = None) -> dict:
    """Render a single-text cell from the shipped constants."""
    entry = row["cells"][cell]
    return _rec(policy_id, entry["verdict"], entry["reason_code"], entry["reason_texts"][0], cell, cited)


def pp_isolation(policy_id: str, row: dict, sections: dict) -> dict:
    value = sections["tenant_isolation"]
    if not isinstance(value, list):
        return _answer(policy_id, row, "section_not_a_list", ["tenant_isolation"])
    never = bad = unusable = clear = False
    for item in value:
        if isinstance(item, str) and item == "null":
            never = True
        elif isinstance(item, dict):
            props = item.get("properties")
            disabled = props.get("isDisabled") if isinstance(props, dict) else None
            if disabled is True:
                bad = True
            elif disabled is False:
                clear = True
            else:
                unusable = True
    if not (never or bad or unusable or clear):
        return _answer(policy_id, row, "no_usable_items", ["tenant_isolation"])
    if bad:
        return _answer(policy_id, row, "flag_bad")
    if never:
        return _answer(policy_id, row, "never_configured")
    if unusable:
        return _answer(policy_id, row, "flag_unusable", ["tenant_isolation"])
    return _answer(policy_id, row, "all_clear")


def _environment_name(value: object) -> bool:
    return type(value) is str and bool(value.strip())


def _dlp_scope(policy: object) -> tuple[str, set[str]] | None:
    """AllEnvironments may omit its list. Every supplied environment must have a non-blank name."""
    if not isinstance(policy, dict):
        return None
    kind = policy.get("environmentType")
    if (kind not in ("AllEnvironments", "OnlyEnvironments", "ExceptEnvironments")
            or "displayName" not in policy or (kind == "AllEnvironments" and "name" not in policy)):
        return None
    environments = policy.get("environments")
    if kind == "AllEnvironments" and environments is None:
        return kind, set()
    if not isinstance(environments, list):
        return None
    names = set()
    for item in environments:
        if not isinstance(item, dict) or not _environment_name(item.get("name")):
            return None
        names.add(item["name"])
    return kind, names


def _dlp_policies(wrappers: list[dict]) -> Iterator[tuple[str, set[str]] | None]:
    """Yield one scope at a time. None marks an unreadable policy or page, distinct from an empty page."""
    for wrapper in wrappers:
        value = wrapper.get("value")
        if not isinstance(value, list):
            yield None
            continue
        for policy in value:
            yield _dlp_scope(policy)


def _default_dlp(policy_id: str, row: dict, tenant_id: object, wrappers: list[dict]) -> dict:
    # A readable AllEnvironments policy proves coverage even without a usable tenant id.
    default = "Default-" + tenant_id if type(tenant_id) is str and tenant_id else None
    seen = unreadable = False
    for scope in _dlp_policies(wrappers):
        if scope is None:
            unreadable = True
            continue
        seen = True
        kind, names = scope
        if kind == "AllEnvironments":
            return _answer(policy_id, row, "default_environment_covered")
        if default is None:
            continue
        if ((kind == "OnlyEnvironments" and default in names)
                or (kind == "ExceptEnvironments" and default not in names)):
            return _answer(policy_id, row, "default_environment_covered")
    if default is None:
        return _answer(policy_id, row, "tenant_id_unusable", ["tenant_id"])
    if unreadable:
        return _answer(policy_id, row, "dlp_structure_unusable", ["dlp_policies"])
    return _answer(policy_id, row, "default_environment_not_covered" if seen else "no_dlp_policies")


def pp_dlp(policy_id: str, row: dict, sections: dict) -> dict:
    record, wrappers = _list_state(policy_id, sections, "dlp_policies")
    if record:
        return record
    if row["params"]["variant"] == "default":
        return _default_dlp(policy_id, row, sections.get("tenant_id"), wrappers)

    unreadable = False
    only: set[str] = set()
    excepted: set[str] | None = None
    for scope in _dlp_policies(wrappers):
        if scope is None:
            unreadable = True
            continue
        kind, names = scope
        if kind == "AllEnvironments":
            return _answer(policy_id, row, "all_environments_policy")
        if kind == "OnlyEnvironments":
            only |= names
        else:
            excepted = names if excepted is None else excepted & names
    record, environments = _list_state(policy_id, sections, "environment_list")
    if record:
        return record
    if any(not _environment_name(item.get("EnvironmentName")) or type(item.get("IsDefault")) is not bool
           for item in environments):
        return _answer(policy_id, row, "environment_list_unusable", ["environment_list"])
    nondefault = {item["EnvironmentName"] for item in environments if item["IsDefault"] is False}
    # An environment is covered by an Only policy that lists it, or by an Except policy that does not. Uncovered ones are
    # those no Only policy lists and every Except policy lists: ``nondefault - names`` once per Except policy was
    # quadratic, so intersect the Except sets (each step is bounded by the smaller set) and subtract the Only union.
    uncovered = (nondefault if excepted is None else nondefault & excepted) - only
    if not uncovered:
        return _answer(policy_id, row, "all_environments_covered" if nondefault else "no_nondefault_environments")
    if unreadable:
        return _answer(policy_id, row, "dlp_structure_unusable", ["dlp_policies"])
    return _answer(policy_id, row, "environment_without_policy")


def pp_constant(policy_id: str, row: dict, sections: dict) -> dict:
    # Missing sections are handled by assess before this constant answer.
    return _answer(policy_id, row, "no_baseline_text", list(row["sections"]))


KINDS = {"pp_flag": pp_flag, "pp_isolation": pp_isolation, "pp_dlp": pp_dlp, "pp_constant": pp_constant}
