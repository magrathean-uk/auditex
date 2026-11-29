"""Boundary mutators (plan D5): the tenant shapes the vectors do not reach.

A mutator takes ``(rng, value, ctx)`` and returns the changed value, ``MISSING`` to drop the field, or ``NOT_APPLICABLE``
when it has nothing to change. Leaf mutators act on scalars, container mutators on lists. ``ctx`` is a ``MutationContext``.
"""
from __future__ import annotations

import copy
import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any


class _Sentinel:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name


MISSING = _Sentinel("MISSING")
NOT_APPLICABLE = _Sentinel("NOT_APPLICABLE")

STAMP = "%Y-%m-%dT%H:%M:%SZ"
_STAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
RETENTION_DAYS = (30, 90, 180, 365)
OVERSIZE_LENGTHS = (65, 129, 300)
OUT_OF_CATALOGUE = ("UNSUPPORTED_VALUE", "unknown", "NOT_A_REAL_SETTING", "__other__")


@dataclass
class MutationContext:
    as_of: datetime
    units: list[str] = field(default_factory=list)  # org-unit ids a nested override may point at


Mutator = Callable[[random.Random, Any, MutationContext], Any]


def missing_field(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    return MISSING


def null_value(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    return NOT_APPLICABLE if value is None else None


def empty_list(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    return [] if isinstance(value, list) and value else NOT_APPLICABLE


def out_of_catalogue_enum(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not isinstance(value, str) or _STAMP_RE.fullmatch(value):
        return NOT_APPLICABLE
    return rng.choice([c for c in OUT_OF_CATALOGUE if c != value])


def bool_as_text(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not isinstance(value, bool):
        return NOT_APPLICABLE
    return rng.choice(("true", "True", "TRUE") if value else ("false", "False", "FALSE"))


def bool_as_int(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    return int(value) if isinstance(value, bool) else NOT_APPLICABLE


def case_variant(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not isinstance(value, str) or _STAMP_RE.fullmatch(value):
        return NOT_APPLICABLE
    options = sorted({value.upper(), value.lower(), value.swapcase(), value.title()} - {value})
    return rng.choice(options) if options else NOT_APPLICABLE


def whitespace_variant(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not isinstance(value, str) or not value:
        return NOT_APPLICABLE
    return rng.choice((f" {value}", f"{value} ", f"{value}\n", f"\t{value}", f"{value[:1]} {value[1:]}"))


def date_edge(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    """A timestamp moved to the as-of instant or just either side of it or of a retention boundary."""
    if not isinstance(value, str) or not _STAMP_RE.fullmatch(value):
        return NOT_APPLICABLE
    anchor = ctx.as_of - timedelta(days=rng.choice((0, *RETENTION_DAYS)))
    moved = anchor + timedelta(seconds=rng.choice((-86400, -1, 0, 1, 86400)))
    return moved.astimezone(UTC).strftime(STAMP)


def _rows(value: Any) -> bool:
    return isinstance(value, list) and any(isinstance(item, dict) for item in value)


def _flip(rng: random.Random, row: dict[str, Any]) -> bool:
    """Change one scalar inside ``row['value']`` (or the row) so a copy disagrees with its original."""
    target = row.get("value") if isinstance(row.get("value"), dict) else row
    for key in sorted(k for k in target if k not in ("unit", "unit_kind", "section", "sort_order")):
        item = target[key]
        if isinstance(item, bool):
            target[key] = not item
            return True
        if isinstance(item, (int, float)):
            target[key] = item + 1
            return True
        if isinstance(item, str) and item:
            target[key] = rng.choice(OUT_OF_CATALOGUE)
            return True
    return False


def duplicate_row(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not _rows(value):
        return NOT_APPLICABLE
    rows = [i for i, item in enumerate(value) if isinstance(item, dict)]
    pick = rng.choice(rows)
    return [*value[: pick + 1], copy.deepcopy(value[pick]), *value[pick + 1 :]]


def tied_rows(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    """A copy of a row with the same unit and ``sort_order`` but a different value: a tie the rule must break."""
    if not _rows(value):
        return NOT_APPLICABLE
    rows = [i for i, item in enumerate(value) if isinstance(item, dict)]
    pick = rng.choice(rows)
    twin = copy.deepcopy(value[pick])
    _flip(rng, twin)
    return [*value[: pick + 1], twin, *value[pick + 1 :]]


def oversize_list(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    if not isinstance(value, list) or not value:
        return NOT_APPLICABLE
    target = rng.choice(OVERSIZE_LENGTHS)
    grown = list(value)
    while len(grown) < target:
        item = copy.deepcopy(value[len(grown) % len(value)])
        if isinstance(item, dict) and isinstance(item.get("unit"), str) and item.get("unit_kind") == "org_unit" and ctx.units:
            item["unit"] = rng.choice(ctx.units)
        grown.append(item)
    return grown


def group_scoped_override(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    """Add a group-targeted copy of a unit-scoped row with a different value."""
    if not _rows(value):
        return NOT_APPLICABLE
    rows = [item for item in value if isinstance(item, dict) and "unit" in item]
    if not rows:
        return NOT_APPLICABLE
    twin = copy.deepcopy(rng.choice(rows))
    twin["unit"] = f"group:{rng.randrange(1, 9)}"
    twin["unit_kind"] = "group"
    _flip(rng, twin)
    return [*value, twin]


def nested_ou_override(rng: random.Random, value: Any, ctx: MutationContext) -> Any:
    """Add an override on another known org unit (usually a child of the row's unit) with a different value."""
    if not _rows(value) or not ctx.units:
        return NOT_APPLICABLE
    rows = [item for item in value if isinstance(item, dict) and item.get("unit_kind") == "org_unit"]
    if not rows:
        return NOT_APPLICABLE
    twin = copy.deepcopy(rng.choice(rows))
    twin["unit"] = rng.choice(ctx.units)
    _flip(rng, twin)
    return [*value, twin]


LEAF_MUTATORS: dict[str, Mutator] = {
    "missing_field": missing_field,
    "null_value": null_value,
    "out_of_catalogue_enum": out_of_catalogue_enum,
    "bool_as_text": bool_as_text,
    "bool_as_int": bool_as_int,
    "case_variant": case_variant,
    "whitespace_variant": whitespace_variant,
    "date_edge": date_edge,
}
CONTAINER_MUTATORS: dict[str, Mutator] = {
    "empty_list": empty_list,
    "duplicate_row": duplicate_row,
    "tied_rows": tied_rows,
    "oversize_list": oversize_list,
    "group_scoped_override": group_scoped_override,
    "nested_ou_override": nested_ou_override,
}
ALL_MUTATORS: dict[str, Mutator] = {**LEAF_MUTATORS, **CONTAINER_MUTATORS}


def apply_random(
    rng: random.Random, value: Any, ctx: MutationContext, table: dict[str, Mutator], only: tuple[str, ...] | None = None
) -> tuple[str, Any] | None:
    """Try the table's mutators in a seeded order; the first that applies wins. ``None`` when none applies."""
    names = sorted(name for name in table if only is None or name in only)
    rng.shuffle(names)
    for name in names:
        result = table[name](rng, copy.deepcopy(value), ctx)
        if result is not NOT_APPLICABLE:
            return name, result
    return None
