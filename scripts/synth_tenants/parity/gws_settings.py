"""GWS Policy API settings (slice E4): the ``gws_policies`` section and its raw Cloud Identity rows.

The model section is the value-rule input (``complete`` plus ``policies`` rows of unit, unit_kind, section, sort_order
and value, the shape of the GWS vectors). :func:`render_policy_rows` turns it into the raw ``policies`` list the Policy
API returns, which is what the offline sample holds and what ScubaGoggles' own provider reads.

The table is built at run time from the committed GWS fixtures (the setting pools of the AIRR kit ``gws_corpus.py``),
one entry per setting section the rules read. Per section one draw decides the shape (plan D5): a pool value, the
realistic default, or one boundary (an unusable value, an empty list, an unusual sort order, a leaf mutation). Only
shapes Google's API returns survive (H2): a tie, a duplicate row or a copy that repeats a scope, a padded, re-cased or
junk enum and an enum the setting never has are drawn and dropped. Realistic shapes include nested OU and group-scoped overrides. A clean
tenant (``clean_every``) draws only values the vectors' met, not-met and not-applicable cases use.

Nothing here imports the engine, so the value pool is filtered by vector provenance, not by the collector's own row
check; the test file proves every clean value passes that check.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from functools import lru_cache
from typing import Any

from .draw import Draw
from .model import REGISTRY, BuildContext
from .mutators import CONTAINER_MUTATORS, MISSING, OUT_OF_CATALOGUE, apply_random
from .pools import GWS_FIXTURES

SETTING_PREFIX = "settings/"
ROOT_UNIT = "ou:root"
ROOT_RAW_ID = "root-ou"
CUSTOMER = "customers/C123"
# Leaf values the rules accept but Google never sends (a legacy spelling); they never feed the clean pool.
_NOT_RAW = frozenset({
    ("api_controls_unconfigured_third_party_apps", "accessLevel", "BLOCK_ALL_SCOPES"),
    ("security_two_step_verification_enforcement_factor", "allowedSignInFactorSet", "BOGUS"),
    ("rule_system_defined_alerts", "displayName", "Custom rule"),
})
# Sections whose lists hold ids of Gmail address lists; Google never sends an id that names no list.
_LIST_REFERENCES = ("gmail_spam_override_lists", "gmail_blocked_sender_lists")
_NOT_RAW_KEYS = frozenset({"other", "note", "conflictingAccountsManagement"})  # fields no schema names
_DURATION = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,9})?s")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_ENUM = re.compile(r"[A-Z][A-Z0-9_]*")
_ROW_BOUNDARY = ("duplicate_row", "tied_rows", "oversize_list", "empty_list")
# Ranks Google can send (it always sends one; a missing or null rank is a shape its API never has, and ScubaGoggles
# cannot hold it either): zero, a gap, a large rank and a fractional one.
_UNUSUAL_RANKS = (0, 7, 100, 2**31, 1.5)
_GROUP_IDS = ("g-all", "g-eng", "g-ext", "g-ops")
# Read-level boundary draws (F1 coverage), as shares of the tenant's boundary mix, so a clean tenant draws none:
# the whole Policy API read absent (the collector did not run or was not in scope: the projection marks the section
# not collected), failed (the collector's error envelope: the projection reads an incomplete read with no rows), and
# rows on org units the Directory read does not list (an OU created or deleted between the two reads: the engine's
# unplaced unit, ``section_shape_unusable``). Each is a state a real collector writes.
READ_NOT_COLLECTED, READ_FAILED, READ_UNPLACED = 0.03, 0.03, 0.3
# A Policy API row whose value breaks its schema (a field of the wrong type): the normaliser attributes it to its
# setting and scope and the projection writes that scope as an entry with no value and no rank (the reducer's
# ``UNUSABLE``, the rules' ``setting_value_unusable``). The model holds that entry; the raw row holds the bad value.
READ_MALFORMED = 0.5
NOT_COLLECTED = {"collection_status": "not_collected"}
UNPLACED_UNITS = ("ou:gone", "ou:moved")  # never in the tree: the core model names units ou:root, ou:a, ou:b, ...
SERVICE_STATES = ({"serviceState": "DISABLED"}, {"serviceState": "ENABLED"})
UNRECOGNISED, RAW_UNKNOWN_STATE = "unrecognised", "SUSPENDED"  # the projection's word for a state outside the vocabulary
GMAIL_PARSED = frozenset({"gmail_rule_states", "gmail_spam_override_lists", "gmail_blocked_sender_lists",
                          "gmail_email_address_lists"})


# The services of the Policy API setting types (``<service>.<setting>``); a section name is the type with its dot
# turned to an underscore, so the longest service prefix splits it. A test checks this against the engine's table.
SERVICES = (
    "access_approval", "access_management", "api_controls", "blogger", "books", "calendar", "chat", "classroom",
    "data_regions", "drive_and_docs", "early_access_apps", "enterprise_service_restrictions", "gemini_app", "gmail",
    "groups_for_business", "location_history", "maps", "meet", "multi_party_approval", "pay", "photos", "play",
    "play_console", "provisioning", "rule", "security", "sites", "takeout", "workspace_marketplace", "youtube",
)


def section_type(section: str) -> str:
    """Projection section name to the raw ``settings/<service>.<setting>`` type."""
    for service in sorted(SERVICES, key=len, reverse=True):
        if section.startswith(service + "_"):
            return f"{SETTING_PREFIX}{service}.{section[len(service) + 1:]}"
    raise ValueError(f"no known service prefix for section {section!r}")


def _plain_leaf(key: str, leaf: Any) -> bool:
    """A leaf in the form the API sends: ints without sign or fraction, bools, upper-case enums, whole-second
    durations, UTC timestamps, and identifiers under keys that name one."""
    if isinstance(leaf, bool):
        return True
    if isinstance(leaf, int):
        return leaf >= 0
    if not isinstance(leaf, str):
        return False
    if key == "displayName":
        return bool(leaf) and leaf == leaf.strip()  # Google never pads a name
    if key.lower().endswith(("id", "ids")) or key.endswith(("Allowlist", "Blocklist", "Addresses")):
        # An identifier holds no whitespace at all (the reader keeps only opaque references, google_policy_schema.py).
        return bool(leaf) and not any(c.isspace() for c in leaf)
    if _STAMP.fullmatch(leaf):
        try:
            datetime.strptime(leaf, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return False
        return True
    return bool(_ENUM.fullmatch(leaf) or _DURATION.fullmatch(leaf))


def _plain(value: Any, key: str = "") -> bool:
    if isinstance(value, dict):
        return all(_plain(item, name) for name, item in value.items())
    if isinstance(value, list):
        return bool(value) and all(_plain(item, key) for item in value)
    return _plain_leaf(key, value)


def _api_shape(value: Any) -> bool:
    """Whether every leaf is in a form the API sends (:func:`_plain`). A boundary draw may break a value the rules
    refuse, but not into a spelling Google never returns (another case, padding, or one of the generator's own junk
    tokens, ``__other__``, ``unknown``, ``UNSUPPORTED_VALUE``, ``NOT_A_REAL_SETTING``)."""
    return (_plain(value) or not _leaves(value)) and not any(leaf in OUT_OF_CATALOGUE for leaf in _leaves(value))


def _named_leaves(value: Any, key: str = "") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        return [pair for name, item in value.items() for pair in _named_leaves(item, name)]
    if isinstance(value, list):
        return [pair for item in value for pair in _named_leaves(item, key)]
    return [(key, value)]


def _leaves(value: Any) -> list[Any]:
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in _leaves(item)]
    if isinstance(value, list):
        return [leaf for item in value for leaf in _leaves(item)]
    return [value]


def _text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _paths(value: Any, path: str = "") -> dict[str, set[str]]:
    """Leaf path (``.key`` for members, ``[]`` for list items) to the type names found there."""
    if isinstance(value, dict):
        out: dict[str, set[str]] = {path: {"dict"}} if path else {}
        for name, item in value.items():
            for key, kinds in _paths(item, f"{path}.{name}").items():
                out.setdefault(key, set()).update(kinds)
        return out
    if isinstance(value, list):
        out = {path: {"list"}}
        for item in value:
            for key, kinds in _paths(item, f"{path}[]").items():
                out.setdefault(key, set()).update(kinds)
        return out
    return {path: {type(value).__name__}}


def _objects(value: Any, path: str = "") -> list[tuple[str, set[str]]]:
    """Every dict under ``value`` as (path, its keys)."""
    if isinstance(value, dict):
        found = [(path, set(value))]
        for name, item in value.items():
            found.extend(_objects(item, f"{path}.{name}"))
        return found
    if isinstance(value, list):
        return [pair for item in value for pair in _objects(item, f"{path}[]")]
    return []


def _distinct(value: Any) -> bool:
    """Whether every list in ``value`` holds each member once (as the API returns them)."""
    if isinstance(value, list):
        return len({_text(item) for item in value}) == len(value) and all(map(_distinct, value))
    if isinstance(value, dict):
        return all(map(_distinct, value.values()))
    return True


class SettingPool:
    """The values one setting section takes: ``clean`` (met, not-met and not-applicable vectors), ``met`` (the
    realistic defaults) and ``unusable`` (values the vectors use for a setting the read refuses)."""

    def __init__(self) -> None:
        self.clean: dict[str, Any] = {}
        self.met: dict[str, Any] = {}
        self.unusable: dict[str, Any] = {}

    def finish(self) -> SettingPool:
        for key in list(self.unusable):
            if key in self.clean:  # also used by a decided vector: a usable value
                del self.unusable[key]
        return self

    def values(self) -> list[Any]:
        """The clean values ScubaGoggles can read (see :meth:`safe`), in key order."""
        if not hasattr(self, "_values"):
            self._values = [self.clean[key] for key in sorted(self.clean) if self.safe(self.clean[key])]
        return self._values

    def safe(self, value: Any) -> bool:
        """Whether ScubaGoggles can read ``value``. It indexes Google's fixed fields directly, so a shape Google never
        sends (a field most clean values carry is missing, a field is null, a field changes type) is a crash there,
        not an answer (plan D11 ``not_expressible``). A key is Google's fixed field when at least 70% of the clean
        objects at its path carry it."""
        if not hasattr(self, "_fixed"):
            clean = list(self.clean.values())
            seen: dict[str, dict[str, int]] = {}
            totals: dict[str, int] = {}
            for item in clean:
                for where, keys in _objects(item):
                    totals[where] = totals.get(where, 0) + 1
                    for key in keys:
                        seen.setdefault(where, {}).setdefault(key, 0)
                        seen[where][key] += 1
            self._fixed = {where: {key for key, n in counts.items() if n >= 0.7 * totals[where]}
                           for where, counts in seen.items()}
            self._types: dict[str, set[str]] = {}
            for item in clean:
                for key, kinds in _paths(item).items():
                    self._types.setdefault(key, set()).update(kinds)
        if any(not self._fixed.get(where, set()) <= keys for where, keys in _objects(value)):
            return False
        if not _distinct(value):  # Google never lists one member twice; the raw read cannot hold such a value
            return False
        return all("NoneType" not in kinds and kinds <= self._types.get(key, kinds)
                   for key, kinds in _paths(value).items())

    def api_shape(self, value: Any) -> bool:
        """:func:`_api_shape`, and every upper-case enum and every ``displayName`` is one the clean values show for that
        field: Google sends a setting's own enum members and alert names, not a token only a refusal vector invented
        (``PASSKEY_ULTRA``) or a name with its case swapped; a field no schema names is never sent."""
        if not hasattr(self, "_members"):
            self._members: dict[str, set[str]] = {}
            for item in self.clean.values():
                for name, leaf in _named_leaves(item):
                    if isinstance(leaf, str) and (name == "displayName" or _ENUM.fullmatch(leaf)):
                        self._members.setdefault(name, set()).add(leaf)
        return _api_shape(value) and all(
            name not in _NOT_RAW_KEYS and not (isinstance(leaf, str) and name in self._members
                                               and (name == "displayName" or _ENUM.fullmatch(leaf))
                                               and leaf not in self._members[name])
            for name, leaf in _named_leaves(value))

    def defaults(self) -> list[Any]:
        return [self.met[key] for key in sorted(self.met) if self.safe(self.met[key])] or self.values()

    def bad(self) -> list[Any]:
        return [self.unusable[key] for key in sorted(self.unusable)]


@lru_cache(maxsize=4)
def setting_table(fixtures: Any = GWS_FIXTURES) -> dict[str, SettingPool]:
    """Setting section to its pool, from the fixtures' rows, in sorted order. Computed at run time and not stored."""
    table: dict[str, SettingPool] = {}
    for path in sorted(fixtures.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            vector = json.loads(line)
            section = vector["sections"].get("gws_policies")
            rows = section.get("policies") if isinstance(section, dict) else None
            if not isinstance(rows, list):
                continue
            verdict = vector.get("verdict")
            for row in rows:
                if not (isinstance(row, dict) and isinstance(row.get("section"), str) and isinstance(row.get("value"), dict)):
                    continue
                pool = table.setdefault(row["section"], SettingPool())
                value, key = row["value"], _text(row["value"])
                nulls = any(leaf is None for leaf in _leaves(value))
                if verdict == "not_assessed" or nulls or not _plain(value) or any(
                        (row["section"], name, leaf) in _NOT_RAW or name in _NOT_RAW_KEYS
                        for name, leaf in _named_leaves(value)):
                    pool.unusable[key] = value  # a value the read refuses, or one only a refusal vector uses
                else:
                    pool.clean[key] = value
                    if verdict == "met":
                        pool.met[key] = value
    for name, pool in table.items():
        if name.endswith("_service_status"):
            # Google sends either state for any service; vectors that show only one would leave the other unreachable
            # (Calendar, Classroom and Meet off everywhere).
            for state in SERVICE_STATES:
                pool.clean.setdefault(_text(state), copy.deepcopy(state))
    done = {name: pool.finish() for name, pool in sorted(table.items())}
    return {name: pool for name, pool in done.items() if pool.values()}


ALERTS = "rule_system_defined_alerts"
ALERT_SET_SHARE = 0.05


@lru_cache(maxsize=1)
def alert_set(fixtures: Any = GWS_FIXTURES) -> tuple[dict[str, Any], ...]:
    """The alert rows of the first met vector that lists several system alert rules at the top unit."""
    for path in sorted(fixtures.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if ALERTS not in line:
                continue
            vector = json.loads(line)
            rows = [row for row in ((vector["sections"].get("gws_policies") or {}).get("policies") or [])
                    if isinstance(row, dict) and row.get("section") == ALERTS and row.get("unit") == ROOT_UNIT]
            if vector.get("verdict") == "met" and len(rows) > 3:
                return tuple(row["value"] for row in rows)
    return ()


# --- the builder ------------------------------------------------------------------------------------------


def _mix(ctx: BuildContext, path: str) -> tuple[float, float, float]:
    drawer = ctx.drawer
    boost = drawer._boost(ctx.section, path)  # noqa: SLF001 - the same package's longest-prefix rule
    mix = boost.mix if boost else drawer.mix
    return mix.pool, mix.default, mix.boundary


def _note(ctx: BuildContext, path: str, origin: str, mutator: str | None = None) -> None:
    if origin != "default":
        ctx.drawer.draws.append(Draw(ctx.section, path, origin, mutator))


def _default_value(section: str, pool: SettingPool) -> Any:
    enabled = {"serviceState": "ENABLED"}
    return copy.deepcopy(enabled if section.endswith("_service_status") and enabled in pool.values() else pool.defaults()[0])


def _row(unit: str, kind: str, section: str, order: Any, value: Any) -> dict[str, Any]:
    row: dict[str, Any] = {"unit": unit, "unit_kind": kind, "section": section, "sort_order": order, "value": value}
    return row


def _section_rows(ctx: BuildContext, section: str, pool: SettingPool, units: list[str], groups: list[str]) -> list[dict]:
    """The rows of one setting section: absent (defaults stay implicit), a root value, or a root value with overrides."""
    rng = ctx.rng
    present = rng.random() < (0.92 if section.endswith("_service_status") else 0.85)
    path = f"{section}"
    p_pool, p_default, _ = _mix(ctx, path)
    roll = rng.random()
    origin = "pool" if roll < p_pool else "default" if roll < p_pool + p_default else "boundary"
    if not present and origin != "boundary":
        return []
    default = _default_value(section, pool)
    values = pool.values()

    def value() -> Any:
        return copy.deepcopy(rng.choice(values)) if origin == "pool" else copy.deepcopy(default)

    rows = [_row(ROOT_UNIT, "org_unit", section, 1, value())]
    for unit in rng.sample(units, min(rng.choice((0, 0, 1, 2)), len(units))):  # a nested OU override, one per unit
        rows.append(_row(unit, "org_unit", section, 1, copy.deepcopy(rng.choice(values))))
    if groups and rng.random() < 0.15:  # a group-scoped override beneath an OU, ranked above it
        unit = rng.choice([ROOT_UNIT, *units]) + "/group:" + rng.choice(groups)
        rows.append(_row(unit, "group", section, rng.choice((1, 2, 3)), copy.deepcopy(rng.choice(values))))
    if origin != "boundary":
        _note(ctx, path, origin)
        return rows
    kinds = ["row", "order", "leaf"] + (["unusable"] if pool.bad() else [])
    kind = rng.choice(kinds)
    if kind == "unusable":
        candidate = copy.deepcopy(rng.choice(pool.bad()))
        if pool.safe(candidate) and pool.api_shape(candidate):
            rows[rng.randrange(len(rows))]["value"] = candidate
            _note(ctx, path, "boundary", "unusable_value")
    elif kind == "order":
        rows[rng.randrange(len(rows))]["sort_order"] = rng.choice(_UNUSUAL_RANKS)
        _note(ctx, path, "boundary", "unusual_rank")
    elif kind == "leaf":
        drawn = len(ctx.drawer.draws)
        leafy = ctx.drawer.fill(ctx.section, rows[0]["value"], path)
        if leafy != rows[0]["value"] and pool.safe(leafy) and pool.api_shape(leafy):
            rows[0]["value"] = leafy
            _note(ctx, path, "boundary", "leaf_mutation")
        else:
            del ctx.drawer.draws[drawn:]  # the mutation was not kept, so it is not a recorded draw
    else:
        hit = apply_random(rng, rows, ctx.drawer.mutation, CONTAINER_MUTATORS, _ROW_BOUNDARY)
        if hit and not (_one_row_per_scope(hit[1]) and all(pool.api_shape(row.get("value")) for row in hit[1] if isinstance(row, dict))):
            hit = None  # a twin or copy Google never sends (a second row for one scope, ``unknown``): keep the rows as drawn
        if hit:
            rows = hit[1]
        _note(ctx, path, "boundary", hit[0] if hit else "default")
    return rows


def _one_row_per_scope(rows: list[Any]) -> bool:
    """Google returns one policy per setting type, unit (and group) and rank, so no two rows share all three."""
    scopes = [(row.get("unit"), row.get("sort_order")) for row in rows if isinstance(row, dict)]
    return len(set(map(repr, scopes))) == len(scopes)


def _referenced_ids(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for name, item in value.items():
            if name != "ruleId" and isinstance(item, list) and all(isinstance(entry, str) for entry in item):
                found.update(item)
            else:
                found |= _referenced_ids(item)
    elif isinstance(value, list):
        for item in value:
            found |= _referenced_ids(item)
    return found


def _resolve_references(policies: list[dict[str, Any]]) -> None:
    """Make every address-list id the policies name exist in the root address-lists row, as it does in Google."""
    wanted: set[str] = set()
    for row in policies:
        if row.get("section") in _LIST_REFERENCES:
            wanted |= _referenced_ids(row.get("value"))
    if not wanted:
        return
    section = "gmail_email_address_lists"
    root = next((r for r in policies if r.get("section") == section and r.get("unit") == ROOT_UNIT), None)
    if root is None:
        root = _row(ROOT_UNIT, "org_unit", section, 1, {"emailAddressList": []})
        policies.append(root)
    value = root.get("value")
    if not (isinstance(value, dict) and isinstance(value.get("emailAddressList"), list)):
        value = root["value"] = {"emailAddressList": []}
    have = {e.get("id") for e in value["emailAddressList"] if isinstance(e, dict)}
    for number, ident in enumerate(sorted(wanted - have)):
        value["emailAddressList"].append({"id": ident, "entry_count": 2 + number % 3, "domain_entry_count": 1})


def _gws_policies(ctx: BuildContext) -> dict[str, Any]:
    units = list(ctx.shared.get("units") or [])
    groups = list(_GROUP_IDS[: ctx.rng.randint(0, len(_GROUP_IDS))])
    policies: list[dict[str, Any]] = []
    for section, pool in setting_table().items():
        policies.extend(_section_rows(ctx, section, pool, units, groups))
    if ctx.rng.random() < ALERT_SET_SHARE and alert_set():
        # Every system alert rule whose default is off, switched on at the top unit (the CC.13.1 met vector's rows).
        policies = [row for row in policies if not (row["section"] == ALERTS and row["unit"] == ROOT_UNIT)]
        policies.extend(_row(ROOT_UNIT, "org_unit", ALERTS, 1, copy.deepcopy(value)) for value in alert_set())
        _note(ctx, ALERTS, "pool", "alert_set")
    _resolve_references(policies)
    # Rows keep the value as drawn, as the vectors do for a value the read refuses; the projection decides what the
    # engine makes of it. ``complete`` stays true unless the read itself failed (``_read_boundary``).
    return _read_boundary(ctx, {"complete": True, "policies": policies})


def _read_boundary(ctx: BuildContext, section: dict[str, Any]) -> dict[str, Any]:
    """The read-level draws (``READ_*``), taken after every row draw so they move no other value of the section."""
    _, _, boundary = _mix(ctx, "read")
    rng = ctx.rng
    if rng.random() < boundary * READ_NOT_COLLECTED:
        _note(ctx, "read", "boundary", "not_collected")
        return dict(NOT_COLLECTED)
    if rng.random() < boundary * READ_FAILED:
        _note(ctx, "read", "boundary", "read_failed")
        return {"complete": False, "policies": []}
    if rng.random() < boundary * READ_UNPLACED:
        table = setting_table()
        for name in rng.sample(sorted(table), rng.randint(1, 4)):
            unit = rng.choice(UNPLACED_UNITS)
            section["policies"].append(_row(unit, "org_unit", name, 1, _default_value(name, table[name])))
        _note(ctx, "read", "boundary", "unplaced_unit")
    if rng.random() < boundary * READ_MALFORMED:
        candidates = [i for i, row in enumerate(section["policies"])
                      if row["unit_kind"] == "org_unit" and row["unit"] not in UNPLACED_UNITS
                      and (_corrupted(row["section"]) or row["section"].endswith("_service_status"))]
        for i in rng.sample(candidates, min(len(candidates), rng.randint(1, 5))):
            row = section["policies"][i]
            if row["section"].endswith("_service_status"):
                # A state outside the vocabulary (a state Google added after the pin): the projection keeps the row
                # and writes the value as unrecognised; ScubaGoggles' str.lower read takes it without a crash.
                row["value"] = {"serviceState": UNRECOGNISED}
                continue
            section["policies"][i] = {"unit": row["unit"], "unit_kind": "org_unit", "section": row["section"],
                                      "sort_order": None}
        if candidates:
            _note(ctx, "read", "boundary", "malformed_value")
    return section


def _corrupted(section: str) -> dict[str, Any] | None:
    """The raw value of a malformed row of ``section``: its default value with the first field given the wrong type
    (a number for text, a flag or a list; text for a number). None when the default has no field to break."""
    table = setting_table()
    if section not in table or section.endswith("_service_status") or section in GMAIL_PARSED:
        # ScubaGoggles reads a service state with str.lower (policy_api.py:71) and iterates the Gmail rule lists
        # (gmail_rules_parser.py:292): a number there is its crash, not an answer.
        return None
    value = _default_value(section, table[section])
    keys = sorted(value) if isinstance(value, dict) else []
    if not keys:
        return None
    key = keys[0]
    item = value[key]
    value[key] = "5" if isinstance(item, int) and not isinstance(item, bool) else 5  # a number for text, a flag, a list
    return value


def malformed(row: dict[str, Any]) -> bool:
    return isinstance(row, dict) and "value" not in row and row.get("sort_order", MISSING) is None


def read_failed(section: Any) -> bool:
    """Whether the model's ``gws_policies`` is the failed read (rendered as the collector's error envelope)."""
    return isinstance(section, dict) and section.get("complete") is False and section.get("policies") == []


REGISTRY.register("gws", "gws_policies", _gws_policies, order=1)


# --- the raw view -----------------------------------------------------------------------------------------


def _raw_id(unit: str) -> str:
    name = unit.removeprefix("ou:")
    return ROOT_RAW_ID if unit == ROOT_UNIT else name


def _raw_value(section: str, value: Any, salt: str) -> Any:
    """The value as Google returns it. Address lists are minimised to id and counts in the model; the raw row holds
    the entries, and every list carries the ``name`` Google always sends (ScubaGoggles reads it)."""
    if section == "api_controls_google_services" and isinstance(value, dict) and isinstance(value.get("services"), list):
        # Google sends the flag with every listed group; the model value keeps the group names the rule reads.
        return {"services": [{"isEnabled": True, **item} if isinstance(item, dict) else item for item in value["services"]]}
    if section == "gmail_spam_override_lists" and isinstance(value, dict) and isinstance(value.get("spamOverride"), list):
        # Google sends the description the admin typed with every override; ScubaGoggles' parser reads it (a missing
        # one is a KeyError in gmail_rules_parser.py, a shape the API never has).
        return {**copy.deepcopy(value), "spamOverride": [
            {"description": f"Override {item.get('ruleId')}", **copy.deepcopy(item)} if isinstance(item, dict) else copy.deepcopy(item)
            for item in value["spamOverride"]]}
    if section.endswith("_service_status") and isinstance(value, dict) and value.get("serviceState") == UNRECOGNISED:
        return {**value, "serviceState": RAW_UNKNOWN_STATE}
    if section != "gmail_email_address_lists" or not isinstance(value, dict) or not isinstance(value.get("emailAddressList"), list):
        return copy.deepcopy(value)
    lists = []
    for number, entry in enumerate(value["emailAddressList"]):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            lists.append(copy.deepcopy(entry))
            continue
        total, domains = entry.get("entry_count"), entry.get("domain_entry_count")
        if not (isinstance(total, int) and isinstance(domains, int) and 0 <= domains <= total):
            total = domains = 0
        tag = hashlib.sha256(f"{salt}:{entry['id']}".encode()).hexdigest()[:8]
        addresses = [{"address": f"d{n}-{tag}.example.org" if n < domains else f"u{n}-{tag}@example.org"}
                     for n in range(total)]
        lists.append({"id": entry["id"], "name": f"List {number + 1} {tag}", "addressList": {"address": addresses}})
    return {"emailAddressList": lists}


def _query(unit: str, kind: str, order: Any) -> dict[str, Any] | None:
    base, _, group = unit.partition("/group:")
    if not base.startswith("ou:") or kind not in ("org_unit", "group") or (kind == "group") != bool(group):
        return None  # a unit outside the grammar has no raw spelling; the caller carries it as an unknown target
    ou = _raw_id(base)
    query: dict[str, Any] = {"orgUnit": f"orgUnits/{ou}"}
    if group:
        query["group"] = f"groups/{group}"
    if order is not MISSING:
        query["sortOrder"] = order
    query["query"] = (f"entity.org_units.exists(org_unit, org_unit.org_unit_id == orgUnitId('{ou}'))"
                      + (f" && entity.groups.exists(group, group.group_id == groupId('{group}'))" if group else ""))
    return query


def render_policy_rows(policies: dict[str, Any], *, seed_text: str = "") -> list[dict[str, Any]]:
    """The raw ``policies`` list for a model ``gws_policies`` section: one Policy API row per model row."""
    rows = []
    for number, row in enumerate(policies.get("policies") or []):
        if not isinstance(row, dict):
            continue
        section = row.get("section")
        unit, kind = str(row.get("unit")), row.get("unit_kind")
        bad = malformed(row)
        query = _query(unit, kind, 1 if bad else row["sort_order"] if "sort_order" in row else MISSING)
        if query is None:
            query = {"orgUnit": f"orgUnits/{unit}", "sortOrder": row.get("sort_order", 1)}
        raw: dict[str, Any] = {
            "name": f"policies/{hashlib.sha256(f'{seed_text}:{number}'.encode()).hexdigest()[:16]}",
            "customer": CUSTOMER,
            "policyQuery": query,
            "setting": {"type": section_type(str(section)),
                        "value": _corrupted(str(section)) if bad else _raw_value(str(section), row.get("value"), seed_text)},
            "type": "ADMIN",
        }
        rows.append(raw)
    return rows


def ou_rows(tenant: dict[str, Any]) -> list[dict[str, Any]]:
    """Directory ``orgUnits`` rows for the model's ``gws_tenant`` tree (the root is the ``/`` unit, not listed)."""
    parents: dict[str, str | None] = tenant.get("org_units") or {}
    paths: dict[str, str] = {ROOT_UNIT: "/"}

    def path(unit: str, seen: tuple[str, ...] = ()) -> str:
        if unit not in paths:
            parent = parents.get(unit)
            head = "" if parent in (None, ROOT_UNIT) or parent in seen or parent not in parents else path(parent, (*seen, unit))
            paths[unit] = f"{head}/{unit.removeprefix('ou:')}"
        return paths[unit]

    rows = []
    for unit in sorted(parents):
        if unit == ROOT_UNIT:
            continue
        parent = parents[unit]
        rows.append({"orgUnitId": f"id:{_raw_id(unit)}", "name": unit.removeprefix("ou:"), "orgUnitPath": path(unit),
                     "parentOrgUnitPath": path(parent) if parent in parents else "/",
                     "parentOrgUnitId": f"id:{_raw_id(parent) if parent in parents else ROOT_RAW_ID}"})
    return rows


def group_ids(policies: dict[str, Any]) -> list[str]:
    """The group ids the policy rows are scoped to, sorted."""
    found = {str(row["unit"]).partition("/group:")[2] for row in policies.get("policies") or []
             if isinstance(row, dict) and "/group:" in str(row.get("unit"))}
    return sorted(found)


def apply_to_sample(sample: dict[str, Any], sections: dict[str, Any], *, seed_text: str = "") -> dict[str, Any]:
    """A copy of ``sample`` (an offline Google Workspace sample) with this tenant's policy rows, org units and groups.

    Only what the E4 model holds is replaced; the directory, DNS and event sections stay as the caller gave them
    until their own builders (slice E5) render theirs.
    """
    out = copy.deepcopy(sample)
    policies = sections.get("gws_policies")
    if isinstance(policies, dict) and policies.get("collection_status") == "not_collected":
        out.pop("google_policies", None)  # no Policy API read in the sample: the projection's not collected
        policies = None
    elif read_failed(policies):
        blocked = {"error": "Forbidden", "error_class": "insufficient_permissions"}
        out["google_policies"] = {"twoStepVerificationPolicies": dict(blocked), "policySettings": dict(blocked)}
        policies = None
    if isinstance(policies, dict):
        rows = render_policy_rows(policies, seed_text=seed_text)
        two_step = [row for row in rows if row["setting"]["type"].startswith(SETTING_PREFIX + "security.two_step")]
        out["google_policies"] = {"twoStepVerificationPolicies": {"value": two_step}, "policySettings": {"value": rows}}
        directory = out.setdefault("google_directory", {})
        known = {str(g.get("id")) for g in (directory.get("groups") or {}).get("value", []) if isinstance(g, dict)}
        extra = [{"id": gid, "email": f"{gid}@example.test", "name": gid} for gid in group_ids(policies) if gid not in known]
        if extra:
            directory.setdefault("groups", {"value": []})["value"].extend(extra)
    tenant = sections.get("gws_tenant")
    if isinstance(tenant, dict):
        out.setdefault("google_directory", {})["orgUnits"] = {"value": ou_rows(tenant)}
    return out
