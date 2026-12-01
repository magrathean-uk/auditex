"""GWS directory, DNS and SSO sections of the parity tenant model (plan slice E5).

The model holds rule-input sections in the shape of the value-rule vectors: ``gws_admins``, ``gws_sso`` and ``gws_dns``,
plus ``gws_directory``, a facts section no rule reads (the domain, the org-unit names, the group tokens, the number of
ordinary users) that the raw view needs. :func:`render_directory` turns the sections into the raw collector payloads
of the offline sample (``google_directory`` users, groups, domains, roles, role assignments, group members and org
units; ``google_sso_assignments``; ``google_dns_posture``), so one model feeds our offline path and ScubaGoggles' own
provider code (H1) with the same rows. Everything is a pure function of the model: ``render_directory(sections)``.

Identity tokens: org unit ``ou:<id>`` is Directory unit ``id:<id>`` (``ou:root`` is the top unit, ``id:root``); group
``group:<id>`` is Directory group ``<id>`` with address ``<id>@<domain>``; privileged user ``<id>`` is Directory user
``<id>`` with address ``<id>@<domain>``. A drawn value the raw side cannot hold (an org unit or group the tenant does
not have, a repeated user) is mapped onto one it can, so a view mismatch is never a fake rule difference.

DNS is modelled so both sides read the same records. Each domain row names the one DMARC record name the collector
selected (its own ``_dmarc.<domain>`` or the nearest parent's, ``inherited``); no other name has a TXT record, so the
intermediate names ScubaGoggles' own tree walk visits are empty on both sides. Real zones can hold other TXT records
at those names; that part is not modelled.
"""
from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Callable
from typing import Any

from .draw import Draw
from .model import REGISTRY, BuildContext
from .mutators import MISSING

ROOT_UNIT = "ou:root"
GROUP_PREFIX = "group:"
SSO_MODES = ("SSO_OFF", "SAML_SSO", "DOMAIN_WIDE_SAML_IF_ENABLED")
API_SSO_MODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}", re.ASCII)
DKIM_SELECTORS = ("google", "selector1", "selector2")
SPF_DEFAULTS = (
    "v=spf1 include:_spf.google.com ~all", "v=spf1 include:_spf.google.com -all", "v=spf1 -all",
    "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net ~all",
)
DMARC_DEFAULTS = (
    "v=DMARC1; p=reject; rua=mailto:reports@dmarc.cyber.dhs.gov", "v=DMARC1; p=quarantine; pct=100",
    "v=DMARC1; p=none; rua=mailto:dmarc@example.net", "v=DMARC1; p=reject; sp=none",
)
DKIM_DEFAULT = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GN"
# Org-unit names: plain ones and the edge shapes Directory allows (unicode, punctuation, digits, spaces, length).
OU_NAMES = (
    "Sales", "Finance", "Engineering", "Legal", "People", "Support", "Students", "Contractors", "EMEA",
    "Étudiants", "R&D", "Ops 2026", "Team (EMEA)", "a", "A", "99 Problems", "Sales-East_2", "x" * 100,
    "名前", "Board / Execs".replace("/", "-"),
)
SUPER_ROLE = {"roleId": "role-super", "roleName": "_SEED_ADMIN_ROLE", "isSuperAdminRole": True}
DELEGATED_ROLE = {
    "roleId": "role-delegated", "roleName": "Help Desk Delegate", "isSuperAdminRole": False,
    "rolePrivileges": [{"privilegeName": "USERS_UPDATE", "serviceId": "00haapch16h1ysv"}],
}
MAX_PRIVILEGED = 12


ROOT_RAW_ID = "root-ou"  # the id Google's own rows, the legacy builder and the Policy API rows (E4) give the top unit


def unit_id(unit: str) -> str:
    return ROOT_RAW_ID if unit == ROOT_UNIT else unit[3:]


def group_id(token: str) -> str:
    return token[len(GROUP_PREFIX):]


def _pick(ctx: BuildContext, path: str, default: Any, ok: Callable[[Any], bool], *, container: bool = False) -> Any:
    """``ctx.pick`` keeping only a value the raw side can hold; any other draw is withdrawn and the default used."""
    value = ctx.pick(path, default, container=container)
    if value is not MISSING and ok(value):
        return value
    ctx.drawer.draws.pop()
    return default


NOT_COLLECTED = {"collection_status": "not_collected"}
GATE_SHARE = 0.15
UNPLACED_ADMIN = 0.1
USER_READ_CUT = 0.1  # of the boundary share: the user read repeats one account with different content
UNRESOLVED = {"user": "user:unresolved", "org_unit": None, "groups": []}  # of the boundary share: one privileged account on an OU path the OU read does not list
UNLISTED_PATH = "/moved-away"  # the raw orgUnitPath of such an account; the core model never names an OU so  # of the boundary share: a section whose read failed outright (a boundary draw, never a clean tenant's)


def not_collected(ctx: BuildContext) -> bool:
    """Boundary draw: the section's read failed outright. It leaves ``complete`` alone: the raw side cannot say
    "incomplete", only "unread", and the offline path reads an unread section as ``not_collected``."""
    hit = ctx.rng.random() < ctx.drawer.mix.boundary * GATE_SHARE
    if hit:
        ctx.drawer.draws.append(Draw(ctx.section, "collection_status", "boundary", "not_collected"))
    return hit


def _is_bool(value: Any) -> bool:
    return isinstance(value, bool)


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_PRIVILEGED


def pick_known(value: Any, known: list[str], salt: str) -> str:
    """``value`` when the tenant has it, else the known item its hash selects (stable, so a pooled row maps the same way)."""
    if value in known:
        return value
    return known[int(hashlib.sha256(f"{salt}:{value}".encode()).hexdigest(), 16) % len(known)]


def build_directory(ctx: BuildContext) -> dict[str, Any]:
    rng = ctx.rng
    units = list(ctx.shared.get("units") or [])
    domain = f"t{rng.randrange(10**6):06d}.example"
    names: dict[str, str] = {}
    for unit in units:  # unique across the tenant (case-insensitively), so no two siblings ever share a name
        taken = {n.casefold() for n in names.values()}
        pool = [n for n in OU_NAMES if n.casefold() not in taken]
        names[unit] = rng.choice(pool or [f"Unit {unit_id(unit)}"])
    groups = [f"{GROUP_PREFIX}g{i + 1}" for i in range(rng.randint(1, 4))]
    aliases = [f"{domain.split('.')[0]}-{label}.example" for label in ("alt", "old")[: rng.randint(0, 2)]]
    return {
        "customer": f"C0{rng.randrange(10**7):07d}", "domain": domain, "root_name": f"Org {domain.split('.')[0]}", "alias_domains": aliases,
        "secondary_domain": f"mail.{domain}" if rng.random() < 0.3 else None,
        "ou_names": names, "groups": groups, "ordinary_users": rng.randint(0, 3),
    }


def _privileged_ok(value: Any) -> bool:
    return isinstance(value, list) and 0 < len(value) <= 80 and all(
        isinstance(row, dict) and isinstance(row.get("user"), str) and row["user"]
        and isinstance(row.get("groups"), list) for row in value)


def build_admins(ctx: BuildContext) -> dict[str, Any]:
    rng = ctx.rng
    units = [ROOT_UNIT, *(ctx.shared.get("units") or [])]
    groups = list(ctx.shared.get("groups") or [])
    count = rng.randint(1, 3)
    default = [{"user": f"p{i + 1}", "org_unit": rng.choice(units),
                "groups": sorted(rng.sample(groups, rng.randint(0, min(2, len(groups)))))} for i in range(count)]
    drawn = _pick(ctx, "privileged", default, _privileged_ok, container=True)
    privileged: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in drawn:
        user = row["user"]
        if user in seen:  # one Directory account per id
            continue
        seen.add(user)
        unit = row.get("org_unit")
        member_of = sorted({pick_known(g, groups, "g") for g in row["groups"] if isinstance(g, str)}) if groups else []
        privileged.append({
            "user": user, "org_unit": pick_known(unit, units, "u") if unit is not None else ROOT_UNIT,
            "groups": member_of,
        })
    super_count = _pick(ctx, "super_admin_count", len(privileged), _is_count)
    while len(privileged) < min(super_count, MAX_PRIVILEGED):
        user = f"p{len(privileged) + 1}"
        if user not in seen:
            seen.add(user)
            privileged.append({"user": user, "org_unit": ROOT_UNIT, "groups": []})
    super_count = min(super_count, len(privileged))
    if not_collected(ctx):
        return dict(NOT_COLLECTED)
    if rng.random() < ctx.drawer.mix.boundary * UNPLACED_ADMIN:
        # An admin whose OU path the OU read does not list (moved or created between the two reads): the projection
        # writes the account with no unit, which COMMONCONTROLS.6.1 cannot place.
        rng.choice(privileged)["org_unit"] = None
        ctx.drawer.draws.append(Draw(ctx.section, "privileged[].org_unit", "boundary", "unplaced_unit"))
    memberships = _pick(ctx, "memberships_complete", True, _is_bool)
    if rng.random() < ctx.drawer.mix.boundary * USER_READ_CUT:
        # The user read returned one account twice with different content (it changed between pages): the projection
        # proves no count, leaves no account placed and adds the unresolved entry (scuba_projection._admins).
        ctx.drawer.draws.append(Draw(ctx.section, "complete", "boundary", "user_read_cut"))
        return {"complete": False, "super_admin_count": 0, "privileged": [dict(UNRESOLVED)],
                "memberships_complete": memberships}
    return {
        "complete": True, "super_admin_count": super_count, "privileged": privileged,
        "memberships_complete": memberships,
    }


def _sso_ok(value: Any) -> bool:
    return isinstance(value, list) and len(value) <= 40 and all(
        isinstance(row, dict) and isinstance(row.get("target"), str) and isinstance(row.get("sso_mode"), str)
        for row in value)


def build_sso(ctx: BuildContext) -> dict[str, Any]:
    rng = ctx.rng
    units = [ROOT_UNIT, *(ctx.shared.get("units") or [])]
    groups = list(ctx.shared.get("groups") or [])
    targets = rng.sample(units, rng.randint(1, min(3, len(units))))
    if groups and rng.random() < 0.3:
        targets.append(rng.choice(groups))
    default = [{"target": t, "sso_mode": rng.choice(SSO_MODES)} for t in targets]
    drawn = _pick(ctx, "assignments", default, _sso_ok, container=True)
    assignments: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in drawn:
        target = row["target"]
        target = pick_known(target, groups, "sg") if target.startswith(GROUP_PREFIX) and groups else (
            pick_known(target, units, "su") if not target.startswith(GROUP_PREFIX) else units[0])
        if target not in seen:  # one assignment per target, as Google holds them
            seen.add(target)
            # The API returns an enum name (one this pin may not know), never a re-cased, padded or look-alike
            # spelling, and never SSO_MODE_UNSPECIFIED (declared invalid; the collector refuses it); a pooled vector
            # string of that kind is replaced, so both views hold what a read can return.
            mode = row["sso_mode"]
            if not API_SSO_MODE.fullmatch(mode) or mode == "SSO_MODE_UNSPECIFIED":
                mode = rng.choice(SSO_MODES)
            assignments.append({"target": target, "sso_mode": mode})
    if not_collected(ctx):
        return dict(NOT_COLLECTED)
    return {"complete": True, "assignments": assignments}


def _domain_rows(facts: dict[str, Any]) -> list[tuple[str, str]]:
    rows = [(facts["domain"], "primary")]
    if facts.get("secondary_domain"):
        rows.append((facts["secondary_domain"], "secondary"))
    rows.extend((name, "alias") for name in facts.get("alias_domains") or [])
    return rows


def _dns_row(ctx: BuildContext, name: str, kind: str, parent: str | None) -> dict[str, Any]:
    rng = ctx.rng
    own = f"_dmarc.{name}"
    inherited = kind == "secondary" and parent is not None and rng.random() < 0.5
    spf = [rng.choice(SPF_DEFAULTS)]
    dmarc = [rng.choice(DMARC_DEFAULTS)] if rng.random() < 0.8 or inherited else []
    row: dict[str, Any] = {
        "domain": name, "alias": kind == "alias", "resolver_error": False,
        "spf": {"records": spf},
        "dkim": {"selectors": {s: [DKIM_DEFAULT] if s == "google" or rng.random() < 0.3 else [] for s in DKIM_SELECTORS}},
        "dmarc": {"query_name": f"_dmarc.{parent}" if inherited else own, "inherited": inherited, "records": dmarc},
    }
    if kind == "alias":  # an alias is judged on its DMARC alone; its own SPF and DKIM are not read
        row.pop("spf"), row.pop("dkim")
    return row


def settle_dns_rows(rows: list[dict[str, Any]], parent: str) -> None:
    """Make the drawn rows ones the collector writes. A failed read (``resolver_error``) holds no answers, so every
    record list of that row is empty; an inherited DMARC row is the parent's answer, so it carries a copy of the
    parent's own records (two different records for one name would read as two DMARC records)."""
    for row in rows:
        if row["resolver_error"] is True:
            row["dmarc"]["records"] = []
            if "spf" in row:
                row["spf"]["records"] = []
                row["dkim"]["selectors"] = {selector: [] for selector in row["dkim"]["selectors"]}
    own = next((row for row in rows if row["domain"] == parent), None)
    for row in rows:
        if row["dmarc"]["inherited"] and row["resolver_error"] is not True and own is not None and row is not own:
            row["dmarc"]["records"] = copy.deepcopy(own["dmarc"]["records"])


def build_dns(ctx: BuildContext) -> dict[str, Any]:
    facts = ctx.shared["facts"]
    domains = _domain_rows(facts)
    rows = [_dns_row(ctx, name, kind, facts["domain"] if kind == "secondary" else None) for name, kind in domains]
    for row in rows:  # each field's own draw: a pooled list, a boundary mutation or the default
        dmarc = row["dmarc"]
        dmarc["records"] = _records(ctx, "domains[].dmarc.records", dmarc["records"])
        if "spf" in row:
            row["spf"]["records"] = _records(ctx, "domains[].spf.records", row["spf"]["records"])
            for selector, records in row["dkim"]["selectors"].items():
                row["dkim"]["selectors"][selector] = _records(ctx, f"domains[].dkim.selectors.{selector}", records)
        row["resolver_error"] = _pick(ctx, "domains[].resolver_error", False, _is_bool)
    settle_dns_rows(rows, facts["domain"])
    if not_collected(ctx):
        return dict(NOT_COLLECTED)
    # A failed resolver read on a base domain leaves the section unproven; the projection accounts for an alias's own.
    return {"complete": not any(row["resolver_error"] for row in rows if not row["alias"]), "domains": rows}


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value) and len(value) <= 130


def _records(ctx: BuildContext, path: str, default: list[str]) -> list[str]:
    """TXT answers for one name: a resolver returns each answer once, and never a blank one."""
    drawn = _pick(ctx, path, default, _strings, container=True)
    return [text for position, text in enumerate(drawn) if text.strip() and text not in drawn[:position]]


def _facts_builder(ctx: BuildContext) -> dict[str, Any]:
    facts = build_directory(ctx)
    ctx.shared["facts"], ctx.shared["groups"] = facts, facts["groups"]
    return facts


# --- raw view -------------------------------------------------------------------------------------------------------


def org_unit_paths(sections: dict[str, Any]) -> dict[str, str]:
    """Unit token to Directory path (``/`` for the top unit); parents come from ``gws_tenant``."""
    parents = sections["gws_tenant"]["org_units"]
    names = sections["gws_directory"]["ou_names"]
    paths = {ROOT_UNIT: "/"}

    def path(unit: str) -> str:
        if unit not in paths:
            parent = parents.get(unit) or ROOT_UNIT
            base = path(parent)
            paths[unit] = f"{base.rstrip('/')}/{names.get(unit, unit_id(unit))}"
        return paths[unit]

    for unit in parents:
        path(unit)
    return paths


def org_unit_name(sections: dict[str, Any], unit: str) -> str:
    """The name Reports events carry for a unit (names are unique across the tenant, the top unit's included)."""
    facts = sections["gws_directory"]
    return facts["root_name"] if unit == ROOT_UNIT else facts["ou_names"].get(unit, unit_id(unit))


def _org_unit_rows(sections: dict[str, Any]) -> list[dict[str, Any]]:
    parents = sections["gws_tenant"]["org_units"]
    paths = org_unit_paths(sections)
    root = {"orgUnitId": f"id:{unit_id(ROOT_UNIT)}", "name": sections["gws_directory"]["root_name"], "orgUnitPath": "/"}
    rows = [root]  # the top unit is listed, so Reports events that name it by name can be placed
    for unit in parents:
        if unit == ROOT_UNIT:
            continue
        parent = parents[unit] or ROOT_UNIT
        rows.append({
            "orgUnitId": f"id:{unit_id(unit)}", "name": org_unit_name(sections, unit),
            "orgUnitPath": paths[unit], "parentOrgUnitPath": paths[parent], "parentOrgUnitId": f"id:{unit_id(parent)}",
        })
    return rows


def _user_rows(sections: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    admins, facts = sections["gws_admins"], sections["gws_directory"]
    domain, paths = facts["domain"], org_unit_paths(sections)
    users: list[dict[str, Any]] = []
    assignments: list[dict[str, Any]] = []
    members: list[dict[str, Any]] = []
    supers = admins.get("super_admin_count", 0)
    privileged = admins.get("privileged", [])
    if admins.get("complete") is False:
        # The cut read: one super admin, listed twice with different content.
        supers, privileged = 1, [{"user": "p1", "org_unit": ROOT_UNIT, "groups": []}]
    for position, row in enumerate(privileged):
        user_id = row["user"]
        is_super = position < supers
        users.append({
            "id": user_id, "primaryEmail": f"{user_id}@{domain}", "name": {"fullName": f"Admin {user_id}"},
            "isAdmin": is_super, "isDelegatedAdmin": not is_super, "isEnrolledIn2Sv": True, "isEnforcedIn2Sv": True,
            "suspended": False, "orgUnitPath": UNLISTED_PATH if row["org_unit"] is None else paths.get(row["org_unit"], "/"),
        })
        assignments.append({"roleId": SUPER_ROLE["roleId"] if is_super else DELEGATED_ROLE["roleId"],
                            "assignedTo": user_id, "assignmentId": f"a-{user_id}"})
        members.extend({"groupEmail": f"{group_id(g)}@{domain}", "id": user_id,
                        "email": f"{user_id}@{domain}", "role": "MEMBER", "type": "USER"} for g in row["groups"])
    if admins.get("complete") is False:
        users.append({**users[0], "name": {"fullName": "Admin p1 (renamed during the read)"}})
    for number in range(facts["ordinary_users"]):
        users.append({
            "id": f"u{number + 1}", "primaryEmail": f"u{number + 1}@{domain}", "name": {"fullName": f"User {number + 1}"},
            "isAdmin": False, "isDelegatedAdmin": False, "isEnrolledIn2Sv": True, "isEnforcedIn2Sv": True,
            "suspended": False, "orgUnitPath": "/",
        })
    return users, assignments, members


def _posture_rows(dns: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for row in dns["domains"] if isinstance(row, dict)]


def unread(section: dict[str, Any]) -> bool:
    return section.get("collection_status") == "not_collected"


def render_directory(sections: dict[str, Any]) -> dict[str, Any]:
    """The raw collector payloads this slice owns, keyed as ``examples/google_workspace_sample.json`` keys them.

    A section the model marks not collected (``collection_status``), and the member lists when ``memberships_complete``
    is false, are rendered as the collector's own failure envelope, so the offline path reads them as unread, never as
    an empty list.
    """
    facts = sections["gws_directory"]
    admins, sso, dns = sections["gws_admins"], sections["gws_sso"], sections["gws_dns"]
    users, assignments, members = _user_rows(sections)
    blocked = {"error": "Forbidden", "error_class": "insufficient_permissions"}
    domain, groups = facts["domain"], facts["groups"]
    directory: dict[str, Any] = {
        "users": dict(blocked) if unread(admins) else {"value": users},
        "groups": {"value": [{"id": group_id(g), "email": f"{group_id(g)}@{domain}", "name": f"Group {group_id(g)}"} for g in groups]},
        "domains": {"value": [{"domainName": facts["domain"], "verified": True, "isPrimary": True,
                               **({"domainAliases": [{"domainAliasName": a, "verified": True} for a in facts["alias_domains"]]}
                                  if facts["alias_domains"] else {})},
                              *([{"domainName": facts["secondary_domain"], "verified": True, "isPrimary": False}]
                                if facts.get("secondary_domain") else [])]},
        "roles": {"value": [dict(SUPER_ROLE), {**DELEGATED_ROLE, "rolePrivileges": list(DELEGATED_ROLE["rolePrivileges"])}]},
        "roleAssignments": {"value": assignments},
        "groupMembers": dict(blocked) if unread(admins) or admins.get("memberships_complete") is False else {"value": members},
        "orgUnits": {"value": _org_unit_rows(sections)},
    }
    if "value" in directory["groupMembers"]:
        # A complete member read carries its empty error list, as the collector writes it (the replay's completeness evidence).
        directory["groupMembersErrors"] = {"value": []}
    out: dict[str, Any] = {"google_directory": directory}
    out["google_sso_assignments"] = {"inboundSsoAssignments": dict(blocked) if unread(sso) else _sso_payload(sso)}
    out["google_dns_posture"] = {
        "domains": directory["domains"], "domainPosture": dict(blocked) if unread(dns) else {"value": _posture_rows(dns)}}
    return out


def _sso_payload(sso: dict[str, Any]) -> dict[str, Any]:
    rows = []
    for row in sso["assignments"]:
        target = row["target"]
        key = {"targetGroup": f"groups/{group_id(target)}"} if target.startswith(GROUP_PREFIX) else {
            "targetOrgUnit": f"orgUnits/{unit_id(target)}"}
        rows.append({**key, "ssoMode": row["sso_mode"]})
    return {"value": rows}


def _tenant_builder() -> Callable[[BuildContext], Any]:
    return next(e.builder for e in REGISTRY.entries("gws") if e.section == "gws_tenant")


_BASE_TENANT = _tenant_builder()


def build_tenant(ctx: BuildContext) -> Any:
    """The core model's ``gws_tenant`` (nested org units) with ``complete`` kept true and the shared names recorded.

    ``complete: false`` has no raw form: a tree the offline path cannot read is an unreadable org-unit list (the
    section is then ``not_collected``, a different state), so that draw is withdrawn rather than rendered as another.
    """
    section = _BASE_TENANT(ctx)
    if isinstance(section, dict) and section.get("complete") is not True:
        section["complete"] = True
        for position in range(len(ctx.drawer.draws) - 1, -1, -1):
            if ctx.drawer.draws[position].path == "complete" and ctx.drawer.draws[position].section == ctx.section:
                del ctx.drawer.draws[position]
                break
    return section


REGISTRY.register("gws", "gws_tenant", build_tenant, order=0)
REGISTRY.register("gws", "gws_directory", _facts_builder, order=5)
REGISTRY.register("gws", "gws_admins", build_admins, order=10)
REGISTRY.register("gws", "gws_sso", build_sso, order=10)
REGISTRY.register("gws", "gws_dns", build_dns, order=10)
