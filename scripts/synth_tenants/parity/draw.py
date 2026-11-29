"""Per-field draws (plan D5): about 40% from the vector pools, 40% the realistic default, 20% a boundary mutator.

``Drawer.pick`` decides one value; ``Drawer.fill`` walks a whole default section and decides every leaf and list in it,
so a section builder can either call ``pick`` for the fields it understands or hand ``fill`` its default value.
Pass 2 of the coverage plan (D6) only changes the mix for chosen ``(section, path-prefix)`` keys through ``boosts``.
"""
from __future__ import annotations

import copy
import json
import random
from dataclasses import dataclass
from typing import Any

from .mutators import (
    CONTAINER_MUTATORS,
    LEAF_MUTATORS,
    MISSING,
    MutationContext,
    apply_random,
)
from .pools import Pools


@dataclass(frozen=True)
class Mix:
    pool: float = 0.4
    default: float = 0.4
    boundary: float = 0.2

    def __post_init__(self) -> None:
        parts = (self.pool, self.default, self.boundary)
        if any(p < 0 for p in parts) or abs(sum(parts) - 1.0) > 1e-9:
            raise ValueError("mix pool, default and boundary must be non-negative and sum to 1")


@dataclass(frozen=True)
class Boost:
    """A mix for every path of ``section`` that starts with ``path`` (empty means the whole section)."""

    section: str
    path: str
    mix: Mix
    mutators: tuple[str, ...] | None = None  # restrict the boundary draw to these mutators


@dataclass(frozen=True)
class Draw:
    section: str
    path: str
    origin: str  # pool | default | boundary
    mutator: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"section": self.section, "path": self.path, "origin": self.origin, "mutator": self.mutator}


DEFAULT_MIX = Mix()


class Drawer:
    def __init__(
        self,
        rng: random.Random,
        pools: Pools,
        mutation: MutationContext,
        mix: Mix = DEFAULT_MIX,
        boosts: tuple[Boost, ...] = (),
    ) -> None:
        self.rng = rng
        self.pools = pools
        self.mutation = mutation
        self.mix = mix
        self.boosts = boosts
        self.draws: list[Draw] = []

    def _boost(self, section: str, path: str) -> Boost | None:
        match = [b for b in self.boosts if b.section == section and path.startswith(b.path)]
        return max(match, key=lambda b: len(b.path)) if match else None

    def pick(self, section: str, path: str, default: Any, *, container: bool = False) -> Any:
        """One value for ``(section, path)``; may return ``MISSING``, which the caller treats as an absent field."""
        boost = self._boost(section, path)
        mix = boost.mix if boost else self.mix
        only = boost.mutators if boost else None
        roll = self.rng.random()
        if roll < mix.pool:
            values = self.pools.values(section, path)
            if values:
                value = json.loads(self.rng.choice(values))
                self.draws.append(Draw(section, path, "pool"))
                return value
        elif roll >= mix.pool + mix.default:
            table = CONTAINER_MUTATORS if container else LEAF_MUTATORS
            hit = apply_random(self.rng, default, self.mutation, table, only)
            if hit is not None:
                self.draws.append(Draw(section, path, "boundary", hit[0]))
                return hit[1]
        self.draws.append(Draw(section, path, "default"))
        return copy.deepcopy(default)

    def fill(self, section: str, default: Any, path: str = "") -> Any:
        """Decide every list and leaf under ``default``; dicts recurse, so each member has its own draw."""
        if isinstance(default, dict):
            out: dict[str, Any] = {}
            wide = len(default) > 8
            for key, item in default.items():
                child = f"{path}.{'{}' if wide else key}" if path else ("{}" if wide else str(key))
                value = self.fill(section, item, child)
                if value is not MISSING:
                    out[key] = value
            return out
        if isinstance(default, list):
            value = self.pick(section, path, default, container=True)
            if value is MISSING or not isinstance(value, list):
                return value
            if value != default:  # a pooled or mutated list is final; only an unchanged one is walked further
                return value
            return [item for item in (self.fill(section, element, f"{path}[]") for element in value) if item is not MISSING]
        return self.pick(section, path, default)
