"""Reproducer minimisation (plan D10): delta debugging over a tenant's sections, then over each section's fields.

``minimise_sections`` is pure: it takes the model's sections and a ``reproduces(sections) -> bool`` the caller builds
from its backends, and returns the smallest sections it found that still reproduce, within a budget of calls. A call
that raises counts as not reproducing, so a section a renderer cannot do without stays in.
"""
from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any


class Budget:
    def __init__(self, tests: int):
        self.left, self.used = tests, 0

    def spend(self) -> bool:
        if self.left <= 0:
            return False
        self.left -= 1
        self.used += 1
        return True


def ddmin(items: list[Any], test: Callable[[list[Any]], bool], budget: Budget) -> list[Any]:
    """Zeller's ddmin: a small subset of ``items`` on which ``test`` still holds (the caller knows it holds on all)."""
    size = 2
    while len(items) >= 2:
        chunk = max(1, len(items) // size)
        parts = [items[i:i + chunk] for i in range(0, len(items), chunk)]
        reduced = False
        for part in parts:
            if len(parts) > 2 and _try(part, test, budget):
                items, size, reduced = part, 2, True
                break
        if not reduced:
            for part in parts:
                rest = [item for item in items if item not in part]
                if rest and _try(rest, test, budget):
                    items, size, reduced = rest, max(size - 1, 2), True
                    break
        if not reduced:
            if size >= len(items):
                break
            size = min(len(items), size * 2)
        if budget.left <= 0:
            break
    return items


def _try(part: list[Any], test: Callable[[list[Any]], bool], budget: Budget) -> bool:
    return budget.spend() and bool(test(part))


def _safe(reproduces: Callable[[dict[str, Any]], bool], sections: dict[str, Any]) -> bool:
    try:
        return bool(reproduces(sections))
    except Exception:  # noqa: BLE001 - a candidate the pipeline cannot take is simply not a reproducer
        return False


def _fields(value: Any) -> list[Any]:
    if isinstance(value, dict):
        return list(value)
    if isinstance(value, list):
        return list(range(len(value)))
    return []


def _keep(value: Any, kept: list[Any]) -> Any:
    if isinstance(value, dict):
        return {key: value[key] for key in value if key in kept}
    return [item for index, item in enumerate(value) if index in kept]


def minimise_sections(sections: dict[str, Any], reproduces: Callable[[dict[str, Any]], bool], *,
                      tests: int = 150) -> dict[str, Any]:
    """``{"reproduces", "sections", "tests", "exhausted", "removed"}``. ``reproduces`` is called on copies."""
    budget = Budget(tests)
    if not budget.spend() or not _safe(reproduces, copy.deepcopy(sections)):
        return {"reproduces": False, "sections": sections, "tests": budget.used, "exhausted": False, "removed": {}}
    names = ddmin(list(sections), lambda keep: _safe(reproduces, copy.deepcopy({k: sections[k] for k in keep})),
                  budget)
    current = {name: copy.deepcopy(sections[name]) for name in sections if name in names}
    for name in list(current):
        atoms = _fields(current[name])
        if len(atoms) < 2 or budget.left <= 0:
            continue
        kept = ddmin(atoms, lambda keep, name=name: _safe(
            reproduces, copy.deepcopy({**current, name: _keep(current[name], keep)})), budget)
        current[name] = _keep(current[name], kept)
    removed: dict[str, Any] = {name: "section" for name in sections if name not in current}
    for name in current:
        gone = len(_fields(sections[name])) - len(_fields(current[name]))
        if gone:
            removed[name] = gone
    return {"reproduces": True, "sections": current, "tests": budget.used, "exhausted": budget.left <= 0,
            "removed": removed}
