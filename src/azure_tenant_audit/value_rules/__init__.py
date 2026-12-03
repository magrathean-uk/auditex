"""Deterministic SCuBA value rules in the engine package.

Order for a policy with a row in ``configs/scuba-value-rules.json`` (plan 2.3, spec section 3): the closed gate, then
the rule's sections absent or marked (``section_not_collected``), then the kind, which always answers. Every answer is
checked against the shipped inventory before it leaves this package.
"""
from __future__ import annotations

import importlib
import pkgutil

from .catalogue import cells_for, row_for, rule_policies
from .gates import closed_gate
from .manual import KIND as MANUAL_KIND
from .manual import manual_only
from .powerbi import aad_3_4, powerbi
from .record import _not_collected, as_pack_response, checked, rule_failure

_REGISTRY: dict | None = None


def _registry() -> dict:
    """Kinds from every module of this package that defines a module-level ``KINDS`` dict (name -> callable).

    A new rule module needs no edit here: it just defines ``KINDS``. A kind defined twice raises.
    """
    global _REGISTRY
    if _REGISTRY is None:
        merged: dict = {}
        for info in pkgutil.iter_modules(__path__):
            if info.name.startswith("_"):
                continue
            kinds = getattr(importlib.import_module(f"{__name__}.{info.name}"), "KINDS", None)
            if not isinstance(kinds, dict):
                continue
            for name, function in kinds.items():
                if name in merged:
                    raise ValueError("Value-rule kind is defined twice")
                merged[name] = function
        _REGISTRY = merged
    return _REGISTRY


def _kind(row):
    kind = row["kind"]
    if kind.startswith("powerbi."):
        return lambda policy_id, row, sections: powerbi(policy_id, sections)
    if kind == "aad_3_4":
        return lambda policy_id, row, sections: aad_3_4(policy_id, sections)
    registry = _registry()
    if kind in registry:
        return registry[kind]
    raise ValueError("Value-rule kind is not implemented")


def _sections_gate(policy_id: str, row: dict, sections: dict):
    """section_not_collected for the rule's missing or marked sections. A kind's late sections (``LATE_SECTIONS``) are
    read on one path only: when they alone are missing the kind runs and gates them on the path that reads them."""
    record = _not_collected(policy_id, sections, row["sections"])
    if record and set(record["cited_sections"]) <= _late_sections().get(row["kind"], frozenset()):
        return None
    return record


def _late_sections() -> dict:
    from .defender_resolution import LATE_SECTIONS
    return LATE_SECTIONS


def assess(policy_id: str, sections: dict):
    row = row_for(policy_id)
    if row is None:
        return None
    if row["kind"] == MANUAL_KIND:
        return checked(manual_only(policy_id, row))
    record = (closed_gate(policy_id, sections) or _sections_gate(policy_id, row, sections)
              or _kind(row)(policy_id, row, sections))
    return checked(record)


__all__ = ["assess", "as_pack_response", "cells_for", "rule_failure", "rule_policies"]
