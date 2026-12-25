"""Emergency-access (break-glass) exclusions in Conditional Access.

An emergency-access account must stay usable when a Conditional Access policy or the MFA service
fails, so every policy that could lock it out (one that requires MFA or blocks) should exclude it.
The check here is narrow on purpose:

* Only enabled policies are judged. A report-only policy enforces nothing, so it cannot lock anyone
  out, and a policy whose grant is a session control or a password change is not a lock-out risk. A
  policy that requires a compliant or hybrid-joined device with no MFA alternative is judged, at
  medium: an emergency account used from an unmanaged device would be refused.
* A policy is judged only when it can reach the accounts: it targets all users, targets a role the
  accounts hold, or names one of the accounts or groups itself. A policy aimed at a role none of the
  accounts holds, or at a user action or an authentication context (which cannot block a sign-in), is
  not judged. When the roles of the accounts cannot be established (the operator listed a group, or an
  object ID the run did not collect) a role-targeted policy is judged, but never graded high.
* An account counts as excluded when the policy excludes it, a group it belongs to (as far as the run read
  the group's members: role-assignable groups), or a directory role it holds (for inferred accounts, the
  Global Administrator role). A policy that excludes none of them that way but excludes a group whose
  members were not read is ``exclusion_unverified``, never ``missing``: the run cannot tell either way.
* The accounts come from the operator when they supply them (``--break-glass-accounts`` or
  ``AUDITEX_BREAK_GLASS_ACCOUNTS``: object IDs, user principal names, mail addresses, display names, or the
  group the policies exclude). Without a list the accounts are inferred, and an inference is weaker evidence:
  users and groups named for emergency access, and holders of the Global Administrator role.
* An entry is looked up in the full user and group lists the run read (the chunk files, never the inline
  sample), by object ID, user principal name, mail and display name. A display name that matches more than
  one account is ambiguous and not guessed at. An entry that matches nothing is ``unresolved``; it is recorded,
  never dropped, and the verdicts are judged without it.

The module is pure: it reads the collected users, groups, role data and each policy's targeting, and
returns what it found. Normalization stores the result and the finding builder grades it.
"""
from __future__ import annotations

import os
import re
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .effective_admins import (
    EVIDENCE_NOT_APPLICABLE,
    SOURCE_GROUP_FANOUT,
    SOURCE_NOT_NEEDED,
    SOURCE_ROLE_ASSIGNMENTS,
    SOURCE_ROLE_DEFINITIONS,
    SUMMARY_KIND,
)
from .identity_controls import EVIDENCE_COLLECTED

ENV_VAR = "AUDITEX_BREAK_GLASS_ACCOUNTS"
SECTION = "break_glass_assessment"
KIND = "break_glass_assessment"

SOURCE_OPERATOR = "operator"
SOURCE_INFERRED = "inferred"
SOURCE_NONE = "none"

STATE_ASSESSED = "assessed"
# No account could be identified: nothing is judged, and baselines read the rule as not assessed.
STATE_NO_ACCOUNTS = "no_accounts_identified"
# The operator listed accounts but none could be found in the collected identity data.
STATE_UNRESOLVED = "operator_accounts_unresolved"

_COMMENT = re.compile(r"(?:^|\s)#.*$")
_GUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_NAME_SIGNALS = ("break glass", "breakglass", "break-glass", "break_glass", "emergency access", "emergency-access", "emergency_access")
_GLOBAL_ADMINISTRATOR = "global administrator"

# Grant controls that make a policy a lock-out risk.
ENFORCES_MFA = "mfa"
ENFORCES_BLOCK = "block"
ENFORCES_DEVICE = "device"
_DEVICE_CONTROLS = {"compliantdevice", "domainjoineddevice"}
_LEGACY_CLIENT_TYPES = {"exchangeactivesync", "other"}


def parse_accounts(value: str | Iterable[str] | None) -> list[str]:
    """Break-glass entries from a comma, semicolon or line separated string (or a list of them).

    Spaces are not separators: a group is listed by its display name, which can contain them. A ``#``
    that starts a line or follows whitespace begins a comment; one inside an entry (a guest user
    principal name contains ``#EXT#``) does not. There is no limit on the number of entries.
    """
    if value is None:
        return []
    chunks = [value] if isinstance(value, str) else [str(item) for item in value if item is not None]
    entries: list[str] = []
    seen: set[str] = set()
    for chunk in chunks:
        for line in chunk.splitlines():
            # A comment starts at a # at the line start or after whitespace; a guest user principal
            # name contains #EXT# and must survive.
            line = _COMMENT.sub("", line)
            for entry in re.split(r"[,;]", line):
                entry = entry.strip().strip("'\"")
                if entry and entry.lower() not in seen:
                    seen.add(entry.lower())
                    entries.append(entry)
    return entries


class PathGivenError(OSError):
    """The list holds the path of a file. The text is fixed and never holds the path."""

    def __init__(self) -> None:
        super().__init__(
            "an entry is the path of a file, not an account. To read the accounts from a file, give @ and its path and "
            "nothing else; a group whose name looks like a path can be given by its object ID")


# A path of any system, also behind a variable. A group name can hold these characters (``Ops/IT``, ``CORP\\bg.admin``,
# ``~Emergency Access``), so one alone is no path; a slash with the extension of a list is.
_PATH = re.compile(
    r"@|.*@(?:[/\\~.]|[A-Za-z]:[/\\])|file:/|~[/\\]|\.{1,2}[/\\]|[A-Za-z]:[/\\]|\\\\|\$\{?\w+\}?[/\\]|%\w+%[/\\]"
    r"|.*[/\\].*\.(?:txt|text|csv|tsv|lst|list|json|ya?ml|conf|cfg|ini|md|xlsx?)$", re.IGNORECASE)
_QUOTES = "'\"`\u2018\u2019\u201c\u201d"


def _is_path(entry: str) -> bool:
    if _PATH.match(entry) or ("@" not in entry and os.path.isfile(entry)):
        return True
    first = re.match(r"/[^/]+(?=/)", entry)  # ``/usr/share/bg`` and not ``/Tier 0/Break Glass``
    return first is not None and os.path.isdir(first[0])


def _accounts_in_text(value: str) -> list[str]:
    """The entries of a list, given as text or read from a file. The list is recorded in the run and shared with the
    customer, so a path of the operator's machine stops the run instead of being kept as an account that matches nobody."""
    entries = parse_accounts(value)
    for entry in entries:
        if _is_path(entry):
            raise PathGivenError
    return entries


def load_accounts_argument(value: str | Sequence[str] | None) -> list[str]:
    """The ``--break-glass-accounts`` value: a list, or ``@path`` for a file with one entry per line.

    Raises ``OSError`` for a file that cannot be admitted or read and for an entry that is a path. Invalid
    UTF-8 is a fixed, path-free ``UnsafeRunFileError``, so a run stops before any tenant call.
    """
    if value is None:
        return []
    if not isinstance(value, str):
        return parse_accounts(list(value))
    value = value.strip().strip(_QUOTES).strip()
    if value.startswith("@"):
        from .guarded_io import UnsafeRunFileError, read_guarded_bytes
        invalid = False
        try:
            text = read_guarded_bytes(value[1:], field="break-glass-accounts").decode("utf-8")
        except UnicodeError:
            invalid = True
        if invalid:
            raise UnsafeRunFileError("break-glass-accounts") from None
        return _accounts_in_text(text)
    return _accounts_in_text(value)


def load_operator_accounts(value: str | Sequence[str] | None) -> list[str]:
    """The list a run starts with: the flag, else ``AUDITEX_BREAK_GLASS_ACCOUNTS``, which takes the same forms."""
    return load_accounts_argument(value) or load_accounts_argument(os.environ.get(ENV_VAR))


def configured_accounts(explicit: Sequence[str] | None = None) -> list[str]:
    """The operator's break-glass list: the explicit argument, else ``AUDITEX_BREAK_GLASS_ACCOUNTS``."""
    if explicit:
        return parse_accounts(list(explicit))
    return load_accounts_argument(os.environ.get(ENV_VAR))


# The reads that say which roles an account holds now. PIM eligibility is not among them: a role-targeted policy applies
# to an active role only, and the role assignment list holds every active one.
_ACTIVE_ROLE_SOURCES = frozenset({SOURCE_ROLE_DEFINITIONS, SOURCE_ROLE_ASSIGNMENTS, SOURCE_GROUP_FANOUT})


def _active_roles_incomplete(admin_rows: Sequence[Mapping[str, Any]]) -> bool:
    """Whether the administrator set's own summary says a read of the active roles was refused, cut or not made."""
    return any(
        source.get("source") in _ACTIVE_ROLE_SOURCES
        and source.get("state") not in {EVIDENCE_COLLECTED, EVIDENCE_NOT_APPLICABLE, SOURCE_NOT_NEEDED}
        for row in admin_rows
        if row.get("kind") == SUMMARY_KIND
        for source in row.get("sources") or []
    )


def _lower(values: Iterable[Any]) -> list[str]:
    return [str(value).lower() for value in values if value not in (None, "")]


class BreakGlassAccounts:
    """The accounts a run treats as emergency access, and how they were found."""

    def __init__(
        self,
        *,
        source: str,
        state: str,
        label_of: Mapping[str, str],
        role_ids: set[str] | None = None,
        unresolved: list[str] | None = None,
        unresolved_detail: list[dict[str, str]] | None = None,
        unverified: list[str] | None = None,
        roles_held: Mapping[str, set[str]] | None = None,
        roles_unknown: bool = False,
        global_admin_role_ids: set[str] | None = None,
        group_members: Mapping[str, set[str]] | None = None,
        group_names: Mapping[str, str] | None = None,
        read_groups: set[str] | None = None,
        active_roles_held: Mapping[str, set[str]] | None = None,
    ) -> None:
        self.source = source
        self.state = state
        # Lower-case object ID -> the name an assessor reads (user principal name or group name).
        self.label_of = dict(label_of)
        self.ids = set(self.label_of)
        self.labels = [self.label_of[identifier] for identifier in sorted(self.label_of)]
        self.role_ids = role_ids or set()
        # Entries that matched no collected user or group, or more than one.
        self.unresolved = unresolved or []
        # The same entries with the reason (``not_found`` or ``ambiguous_display_name``), as ``{"entry", "reason"}`` rows.
        self.unresolved_detail = unresolved_detail or []
        # Object IDs the operator listed that are not among the collected users or groups. They still match a policy's
        # exclusion by id, but nothing confirms the account exists.
        self.unverified = unverified or []
        # Lower-case user ID -> lower-case ids of the directory roles the user holds (any route the run read).
        self.roles_held = {key: set(value) for key, value in (roles_held or {}).items()}
        # The same, active assignments only: a role exclusion leaves out its active holders, and an account that is
        # only eligible for the role signs in without it.
        self.active_roles_held = {key: set(value) for key, value in (active_roles_held or {}).items()}
        # True when an account is a group or an object the run did not collect, or the role reads are incomplete: its
        # roles cannot be listed.
        self.roles_unknown = roles_unknown
        self.global_admin_role_ids = global_admin_role_ids or set()
        # Lower-case group ID -> lower-case ids of the members the run read.
        self.group_members = {key: set(value) for key, value in (group_members or {}).items()}
        # Lower-case group ID -> name, for the collected groups.
        self.group_names = dict(group_names or {})
        # Lower-case ids of the groups whose members the run read. An exclusion of any other group, collected or not,
        # might cover an account, and the run cannot tell.
        self.read_groups = set(read_groups or ())

    def held_roles(self) -> set[str]:
        """Every directory role one of the accounts holds."""
        return {role for roles in self.roles_held.values() for role in roles}

    def covers(self, targeting: Mapping[str, Any]) -> list[str]:
        """Labels of the accounts a policy excludes: by user or group, by a group the run read the members of, or by a
        role the account holds (inferred accounts: the Global Administrator role they were inferred from)."""
        excluded_groups = set(_lower(targeting.get("exclude_groups", [])))
        excluded = set(_lower(targeting.get("exclude_users", []))) | excluded_groups
        excluded_roles = set(_lower(targeting.get("exclude_roles", [])))
        member_of_excluded = {
            member for group in excluded_groups for member in self.group_members.get(group, ())
        }
        hits = [
            self.label_of[identifier]
            for identifier in sorted(self.label_of)
            if identifier in excluded
            or identifier in member_of_excluded
            or self.active_roles_held.get(identifier, set()) & excluded_roles
        ]
        if self.role_ids & excluded_roles and not any(
            self.active_roles_held.get(identifier, set()) & excluded_roles for identifier in self.label_of
        ):
            hits.append("a role the policy excludes")
        return hits

    def unverified_exclusions(self, targeting: Mapping[str, Any]) -> list[str]:
        """Names (the id for a group that was not collected) of the excluded groups whose members the run did not read
        and that are not themselves a listed account."""
        return [
            self.group_names.get(group, group)
            for group in sorted(set(_lower(targeting.get("exclude_groups", []))))
            if group not in self.read_groups and group not in self.label_of
        ]


def resolve_accounts(
    configured: Sequence[str],
    *,
    users: Sequence[Mapping[str, Any]],
    groups: Sequence[Mapping[str, Any]],
    role_assignments: Sequence[Mapping[str, Any]],
    role_definitions: Sequence[Mapping[str, Any]],
    admin_rows: Sequence[Mapping[str, Any]] = (),
    membership_edges: Sequence[Mapping[str, Any]] = (),
    read_member_groups: Iterable[str] | None = None,
) -> BreakGlassAccounts:
    """Resolve the operator's list against the collected identity data, or infer the accounts.

    An entry resolves to a user (object ID, user principal name or mail) or a group (object ID or display
    name), or, failing those, to the one user or group with that display name. ``users`` and ``groups`` must be
    the full lists the run read: an account beyond the inline sample is found only there. An object ID that is
    not in the collected users or groups is still matched against the policies' exclusions as given, and listed
    as unverified. An entry that matches nothing, or a display name more than one account carries, is unresolved.

    ``admin_rows`` (the effective administrator set's rows, its summary included) and ``role_assignments`` give the roles each
    user holds, so a role-targeted policy is judged only when it can reach an account. ``membership_edges``
    (members of role-assignable groups) let a group the policy excludes cover the accounts in it.
    ``read_member_groups`` names the groups whose member read succeeded, empty or not (by default the groups with
    membership edges); any other group's membership is unknown, so excluding it is unverified.
    """
    user_by_key: dict[str, Mapping[str, Any]] = {}
    for user in users:
        for key in (user.get("id"), user.get("userPrincipalName"), user.get("mail")):
            if key:
                user_by_key.setdefault(str(key).lower(), user)
    group_by_key: dict[str, Mapping[str, Any]] = {}
    for group in groups:
        if group.get("id"):
            group_by_key.setdefault(str(group["id"]).lower(), group)
    # Display names: users and groups alike, so a name that is both is ambiguous rather than guessed.
    by_display_name: dict[str, list[tuple[str, Mapping[str, Any]]]] = {}
    for kind, rows in (("user", users), ("group", groups)):
        for row in rows:
            if row.get("id") and row.get("displayName"):
                by_display_name.setdefault(str(row["displayName"]).lower(), []).append((kind, row))

    role_by_id = {str(role.get("id")): role for role in role_definitions if role.get("id")}
    # A role definition with no id cannot be matched to an assignment, and it might be Global Administrator: it is
    # skipped and the roles of every account read as unknown (never as a clean, complete list).
    role_definitions_malformed = any(not role.get("id") for role in role_definitions)
    roles_incomplete = role_definitions_malformed or _active_roles_incomplete(admin_rows)
    global_admin_role_ids = {
        str(role["id"]).lower()
        for role in role_definitions
        if role.get("id") and str(role.get("displayName") or "").lower() == _GLOBAL_ADMINISTRATOR
    }
    group_members: dict[str, set[str]] = {}
    for edge in membership_edges:
        if edge.get("relationship") == "member" and edge.get("group_id") and edge.get("member_id"):
            group_members.setdefault(str(edge["group_id"]).lower(), set()).add(str(edge["member_id"]).lower())
    roles_by_principal: dict[str, set[str]] = {}
    active_by_principal: dict[str, set[str]] = {}
    for assignment in role_assignments:
        principal, role_id = assignment.get("principalId"), assignment.get("roleDefinitionId")
        if isinstance(principal, str) and principal and role_id:
            roles_by_principal.setdefault(principal.lower(), set()).add(str(role_id).lower())
            active_by_principal.setdefault(principal.lower(), set()).add(str(role_id).lower())
    # Raw role assignments are active: a group's active role reaches its members, and the members of nested groups.
    for group in [key for key in active_by_principal if key in group_members]:
        group_roles = set(active_by_principal[group])
        seen, pending = {group}, deque([group])
        while pending:
            for member in group_members.get(pending.popleft(), ()):
                if member not in seen:
                    seen.add(member)
                    roles_by_principal.setdefault(member, set()).update(group_roles)
                    active_by_principal.setdefault(member, set()).update(group_roles)
                    pending.append(member)
    for row in admin_rows:
        principal = row.get("principal_id")
        if not principal:
            continue
        for role in row.get("roles") or []:
            if role.get("role_definition_id"):
                roles_by_principal.setdefault(str(principal).lower(), set()).add(str(role["role_definition_id"]).lower())
                if role.get("route") != "pim_eligible" and role.get("group_assignment") != "eligible":
                    active_by_principal.setdefault(str(principal).lower(), set()).add(
                        str(role["role_definition_id"]).lower()
                    )
            if role.get("global_administrator") and role.get("role_definition_id"):
                global_admin_role_ids.add(str(role["role_definition_id"]).lower())
    # Only groups whose member read succeeded have known membership; a failed, skipped or unexpanded read is unknown.
    read_groups = set(group_members) if read_member_groups is None else {str(group).lower() for group in read_member_groups}
    group_names = {
        str(group["id"]).lower(): str(group.get("displayName") or group["id"]) for group in groups if group.get("id")
    }

    def role_view(label_of: Mapping[str, str]) -> tuple[dict[str, set[str]], bool]:
        user_ids = {str(user["id"]).lower() for user in users if user.get("id")}
        held = {key: roles_by_principal.get(key, set()) for key in label_of if key in user_ids}
        return held, any(key not in user_ids for key in label_of)

    active_held = {key: set(value) for key, value in active_by_principal.items()}

    label_of: dict[str, str] = {}
    if configured:
        unresolved: list[str] = []
        unresolved_detail: list[dict[str, str]] = []
        unverified: list[str] = []

        def add_user(user: Mapping[str, Any]) -> None:
            label_of[str(user["id"]).lower()] = str(user.get("userPrincipalName") or user.get("displayName") or user["id"])

        def add_group(group: Mapping[str, Any]) -> None:
            label_of[str(group["id"]).lower()] = str(group.get("displayName") or group["id"])

        for entry in configured:
            key = entry.lower()
            user = user_by_key.get(key)
            group = group_by_key.get(key)
            named = by_display_name.get(key, [])
            if user is not None and user.get("id"):
                add_user(user)
            elif group is not None and group.get("id"):
                add_group(group)
            elif len(named) == 1:
                (kind, row), = named
                (add_user if kind == "user" else add_group)(row)
            elif len(named) > 1:
                unresolved.append(entry)
                unresolved_detail.append({"entry": entry, "reason": "ambiguous_display_name"})
            elif _GUID.fullmatch(entry):
                label_of[key] = entry
                unverified.append(entry)
            else:
                unresolved.append(entry)
                unresolved_detail.append({"entry": entry, "reason": "not_found"})
        held, unknown = role_view(label_of)
        unknown = unknown or roles_incomplete
        return BreakGlassAccounts(
            source=SOURCE_OPERATOR,
            state=STATE_ASSESSED if label_of else STATE_UNRESOLVED,
            label_of=label_of,
            unresolved=unresolved,
            unresolved_detail=unresolved_detail,
            unverified=unverified,
            roles_held=held,
            roles_unknown=unknown,
            global_admin_role_ids=global_admin_role_ids,
            group_members=group_members,
            group_names=group_names,
            read_groups=read_groups,
            active_roles_held=active_held,
        )

    for user in users:
        text = f"{user.get('userPrincipalName') or ''} {user.get('displayName') or ''}".lower()
        if user.get("id") and any(signal in text for signal in _NAME_SIGNALS):
            label_of[str(user["id"]).lower()] = str(user.get("userPrincipalName") or user.get("displayName") or user["id"])
    for group in groups:
        name = str(group.get("displayName") or "").lower()
        if group.get("id") and any(signal in name for signal in _NAME_SIGNALS):
            label_of[str(group["id"]).lower()] = str(group.get("displayName") or group["id"])
    role_ids: set[str] = set()
    for assignment in role_assignments:
        role = role_by_id.get(str(assignment.get("roleDefinitionId")))
        principal = assignment.get("principalId")
        if role is None or not isinstance(principal, str) or not principal:
            continue
        if str(role.get("displayName") or "").lower() == _GLOBAL_ADMINISTRATOR:
            identifier = principal.lower()
            role_ids.add(str(role["id"]).lower())
            user = user_by_key.get(identifier)
            label_of.setdefault(identifier, str((user or {}).get("userPrincipalName") or principal))
    held, unknown = role_view(label_of)
    unknown = unknown or roles_incomplete
    return BreakGlassAccounts(
        source=SOURCE_INFERRED if label_of else SOURCE_NONE,
        state=STATE_ASSESSED if label_of else STATE_NO_ACCOUNTS,
        label_of=label_of,
        role_ids=role_ids,
        roles_held=held,
        roles_unknown=unknown,
        global_admin_role_ids=global_admin_role_ids,
        group_members=group_members,
        group_names=group_names,
        read_groups=read_groups,
        active_roles_held=active_held,
    )


def enforcement(targeting: Mapping[str, Any]) -> str | None:
    """``block``, ``mfa`` or ``device`` for a policy whose grant control can lock an account out.

    ``device`` is a compliant or hybrid-joined device requirement with no MFA alternative: either the
    grant is those controls alone, or the operator is AND. Any MFA control or authentication strength
    makes the policy ``mfa``; a block makes it ``block``.
    """
    grant = targeting.get("grant") or {}
    controls = set(_lower(grant.get("built_in_controls") or []))
    if "block" in controls:
        return ENFORCES_BLOCK
    if "mfa" in controls or grant.get("authentication_strength"):
        return ENFORCES_MFA
    if controls & _DEVICE_CONTROLS and (not controls - _DEVICE_CONTROLS or str(grant.get("operator") or "").upper() == "AND"):
        return ENFORCES_DEVICE
    return None


def applies_to_accounts(targeting: Mapping[str, Any], accounts: BreakGlassAccounts) -> str | None:
    """Why a policy can reach the break-glass accounts, or ``None`` when it cannot be shown to.

    ``all_users`` and ``administrator_roles`` are certain reaches (the latter only when the policy includes
    a role one of the accounts holds); ``administrator_roles_unverified`` is a role-targeted policy when the
    roles of the accounts cannot be listed (a group, an object the run did not collect, or a role read that was refused
    or cut); ``names_account``
    is a policy whose include list names an account or group directly. A policy aimed at other groups or
    users, or at roles none of the accounts holds, is not judged: the membership of a group the run did not
    read cannot be assumed.
    """
    include_users = _lower(targeting.get("include_users") or [])
    if "all" in include_users:
        return "all_users"
    include_roles = set(_lower(targeting.get("include_roles") or []))
    if include_roles:
        if include_roles & accounts.held_roles():
            return "administrator_roles"
        if accounts.roles_unknown:
            return "administrator_roles_unverified"
    named = set(include_users) | set(_lower(targeting.get("include_groups") or []))
    return "names_account" if named & accounts.ids else None


def _applies_to_all_applications(targeting: Mapping[str, Any]) -> bool:
    included = _lower(targeting.get("include_applications") or [])
    return not included or "all" in included


def _legacy_clients_only(targeting: Mapping[str, Any]) -> bool:
    client_types = set(_lower(targeting.get("client_app_types") or []))
    return bool(client_types) and client_types <= _LEGACY_CLIENT_TYPES


def is_broad(targeting: Mapping[str, Any], enforces: str, reach: str, accounts: BreakGlassAccounts | None = None) -> bool:
    """A lock-out of every administrator is possible: MFA, or a block that is not legacy-protocol only,
    over all users or over Global Administrator, and over all applications. A device requirement can be met
    by enrolling a device, so it is judged but never broad. A policy for another administrator role (Helpdesk
    Administrator, say) cannot lock a Global Administrator out, so it is judged but not broad."""
    if enforces == ENFORCES_DEVICE:
        return False
    if reach not in {"all_users", "administrator_roles"} or not _applies_to_all_applications(targeting):
        return False
    if (
        reach == "administrator_roles"
        and accounts is not None
        and not set(_lower(targeting.get("include_roles") or [])) & accounts.global_admin_role_ids
    ):
        return False
    return enforces == ENFORCES_MFA or not _legacy_clients_only(targeting)


def assess_policy(targeting: Mapping[str, Any], state: str, accounts: BreakGlassAccounts) -> dict[str, Any]:
    """Whether one policy is in scope for the check, and whether it excludes the accounts.

    ``in_scope`` needs an enabled policy that enforces MFA or blocks and can reach the accounts.
    ``missing`` is an in-scope policy that excludes none of them. A policy that excludes none of them by a route
    the run can see, but does exclude a group whose members the run did not read, is not ``missing``: it is
    ``exclusion_unverified``, with those groups in ``unverified_exclusion_groups``, because the accounts may well
    be in it. A policy aimed at a user action or an authentication context is not a sign-in control and is never
    in scope.
    """
    result: dict[str, Any] = {"in_scope": False, "missing": False}
    enforces = enforcement(targeting)
    if state != "enabled" or enforces is None or accounts.state != STATE_ASSESSED:
        return result
    if targeting.get("include_user_actions") or targeting.get("include_authentication_contexts"):
        return result
    reach = applies_to_accounts(targeting, accounts)
    if reach is None:
        return result
    excluded = accounts.covers(targeting)
    result.update(
        {
            "in_scope": True,
            "enforces": enforces,
            "reach": reach,
            "broad": is_broad(targeting, enforces, reach, accounts),
            "excluded_accounts": excluded,
            "missing": not excluded,
        }
    )
    unread = [] if excluded else accounts.unverified_exclusions(targeting)
    if unread:
        result.update({"missing": False, "exclusion_unverified": True, "unverified_exclusion_groups": unread})
    if accounts.source == SOURCE_OPERATOR and excluded:
        result["not_excluded_accounts"] = [label for label in accounts.labels if label not in excluded]
    return result


def grade(source: str, flagged: Sequence[Mapping[str, Any]]) -> str:
    """``high`` only for operator-supplied accounts and a policy that can lock every administrator out;
    an inferred account list is a guess, so it never rates above ``medium``."""
    if source == SOURCE_OPERATOR and any(item.get("broad") for item in flagged):
        return "high"
    return "medium"
