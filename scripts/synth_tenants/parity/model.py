"""The tenant model: everything one tenant is, built from ``(seed, index)`` alone (plan D2).

``sections`` holds each section in the shape of the value-rule vectors' ``sections`` (the GWS offline sample's raw
rows, or the M365 section values); the E slices add the section builders and the emitters that render views from it.
Each section draws from its own random stream, so adding a section never moves another section's values.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..core import as_of_instant, iso, tenant_rng
from ..spec import ParitySpec
from . import PARITY_VERSION
from .draw import Boost, Drawer, Mix
from .mutators import MISSING, MutationContext
from .pools import Pools

# Builder modules written by the E slices; each registers itself with REGISTRY on import.
BUILDER_MODULES = (
    "m365_aad", "m365_exo", "m365_security", "m365_collab", "gws_settings", "gws_directory", "gws_events",
)


@dataclass
class BuildContext:
    """What a section builder sees: its own stream, the drawer for this section and the tenant's shared facts."""

    section: str
    provider: str
    rng: random.Random
    drawer: Drawer
    as_of: datetime
    as_of_text: str
    users: int
    shared: dict[str, Any]

    def pick(self, path: str, default: Any, *, container: bool = False) -> Any:
        return self.drawer.pick(self.section, path, default, container=container)

    def fill(self, default: Any) -> Any:
        return self.drawer.fill(self.section, default)


Builder = Callable[[BuildContext], Any]


@dataclass(frozen=True)
class Entry:
    section: str
    builder: Builder
    order: int


class Registry:
    def __init__(self) -> None:
        self._entries: dict[str, dict[str, Entry]] = {}

    def register(self, provider: str, section: str, builder: Builder, order: int = 10) -> None:
        """Add a section builder; lower ``order`` runs first and may put facts in ``ctx.shared`` for later ones."""
        self._entries.setdefault(provider, {})[section] = Entry(section, builder, order)

    def entries(self, provider: str) -> list[Entry]:
        return sorted(self._entries.get(provider, {}).values(), key=lambda e: (e.order, e.section))


REGISTRY = Registry()


def load_builders() -> list[str]:
    """Import the E slices' builder modules that exist; a module that fails for any other reason raises."""
    loaded = []
    for name in BUILDER_MODULES:
        try:
            importlib.import_module(f"{__package__}.{name}")
        except ModuleNotFoundError as exc:
            if exc.name != f"{__package__}.{name}":
                raise
        else:
            loaded.append(name)
    return loaded


def pool_ids(provider: str, pools: Pools) -> dict[str, str]:
    """What a run records about its pools. ``pool_id`` leaves out the Teams rule vectors that the Microsoft 365 Teams
    sections also draw from, so those runs record ``teams_pool_id`` as well."""
    ids = {"pool_id": pools.digest()}
    if provider == "m365":
        from .m365_collab import teams_pool_id  # that module imports this one
        ids["teams_pool_id"] = teams_pool_id(pools)
    return ids


@dataclass
class TenantModel:
    seed: int
    index: int
    provider: str
    as_of: str
    users: int
    pool_id: str
    clean: bool = False
    sections: dict[str, Any] = field(default_factory=dict)
    focus: list[str] = field(default_factory=list)  # Microsoft 365: the sections that took boundary draws
    draws: list[dict[str, Any]] = field(default_factory=list)  # pool and boundary draws; defaults are implied

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": PARITY_VERSION, "seed": self.seed, "index": self.index, "provider": self.provider,
            "as_of": self.as_of, "users": self.users, "pool_id": self.pool_id,
            "clean": self.clean, "focus": self.focus,
            "sections": self.sections, "draws": self.draws,
        }

    def line(self) -> str:
        """Canonical one-line JSON: sorted keys, compact, ASCII, no trailing newline. Byte-identical for equal input."""
        return json.dumps(self.as_dict(), sort_keys=True, ensure_ascii=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.line().encode("ascii")).hexdigest()


def spec_mix(spec: ParitySpec, clean: bool = False) -> Mix:
    """The spec's mix; for a clean tenant the boundary share moves to pool and default in their own proportion."""
    pool, default, boundary = spec.mix
    if not clean or boundary == 0:
        return Mix(pool, default, boundary)
    base = pool + default
    return Mix(pool / base, default / base, 0.0) if base else Mix(0.0, 1.0, 0.0)


def spec_boosts(spec: ParitySpec, clean: bool = False) -> tuple[Boost, ...]:
    if clean:  # a clean tenant ignores boosts: they exist to reach boundary cells
        return ()
    return tuple(
        Boost(b["section"], b.get("path", ""), Mix(*b["mix"]), tuple(b["mutators"]) if b.get("mutators") else None)
        for b in spec.boosts
    )


# Microsoft 365 boundary draws land in one or two focus sections per tenant (plan D5 at section grain). The M365
# projections withhold a whole section on any one unreadable leaf, and a policy cites up to ten sections, so per-leaf
# boundary draws everywhere left almost no policy with all its sections readable (P1: 95,144 lane A judgements
# auditex_not_assessed). Inside a focus section the spec's mix applies leaf by leaf; every other section takes the clean
# mix (pool and default, renormalised), which the builders also conform to the shapes the collectors return.
FOCUS_SECTIONS = (1, 1, 2)


def focus_sections(spec: ParitySpec, index: int, sections: list[str], clean: bool) -> list[str]:
    """The sections of a Microsoft 365 tenant that take boundary draws: none for a clean tenant, else one or two drawn
    from their own stream, plus every section a pass-2 boost names (a boost exists to reach that section's cells)."""
    if clean or spec.provider != "m365" or not sections:
        return []
    rng = tenant_rng(f"{spec.seed}:{spec.provider}:focus", index)
    chosen = set(rng.sample(sorted(sections), min(len(sections), rng.choice(FOCUS_SECTIONS))))
    chosen |= {b["section"] for b in spec.boosts if b.get("section") in sections}
    return sorted(chosen)


def build_model(spec: ParitySpec, index: int, pools: Pools, registry: Registry = REGISTRY,
                facts: dict[str, Any] | None = None) -> TenantModel:
    """The tenant for ``(spec.seed, index)``. The same inputs give the same model, byte for byte.

    ``facts`` seeds what the builders share; only the frozen reference archive needs it, to rebuild its older inputs."""
    if not 0 <= index < spec.count:
        raise ValueError(f"index {index} is outside 0..{spec.count - 1}")
    as_of = as_of_instant(spec.as_of)
    users = tenant_rng(f"{spec.seed}:users", index).randint(*spec.users)
    mutation = MutationContext(as_of=as_of)
    clean = spec.is_clean(index)
    mix, boosts = spec_mix(spec, clean), spec_boosts(spec, clean)
    calm = spec_mix(spec, True)
    shared: dict[str, Any] = dict(facts or {})
    model = TenantModel(spec.seed, index, spec.provider, iso(as_of), users, pools.digest(), clean)
    entries = registry.entries(spec.provider)
    model.focus = focus_sections(spec, index, [e.section for e in entries], clean)
    for entry in entries:
        rng = tenant_rng(f"{spec.seed}:{spec.provider}:{entry.section}", index)
        own = mix if spec.provider != "m365" or entry.section in model.focus else calm
        drawer = Drawer(rng, pools, mutation, own, boosts)
        ctx = BuildContext(entry.section, spec.provider, rng, drawer, as_of, iso(as_of), users, shared)
        value = entry.builder(ctx)
        if value is not MISSING:
            model.sections[entry.section] = value
        model.draws.extend(d.as_dict() for d in drawer.draws if d.origin != "default")
    return model


def _gws_tenant(ctx: BuildContext) -> dict[str, Any]:
    """OUs as the vectors write them: ``ou:root`` plus ``ou:a``... each under an earlier unit, so nesting varies."""
    count = ctx.rng.randint(3, 12)
    units = ["ou:root", *[f"ou:{chr(97 + i)}" for i in range(count - 1)]]
    parents: dict[str, str | None] = {"ou:root": None}
    for position, unit in enumerate(units[1:], start=1):
        parents[unit] = ctx.rng.choice(units[:position])
    ctx.shared["units"] = units[1:]
    ctx.drawer.mutation.units = units[1:]
    section: dict[str, Any] = {"as_of": ctx.as_of_text, "top_unit": "ou:root", "org_units": parents}
    complete = ctx.pick("complete", True)
    if complete is not MISSING:
        section["complete"] = complete
    return section


REGISTRY.register("gws", "gws_tenant", _gws_tenant, order=0)
