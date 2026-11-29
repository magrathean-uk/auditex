"""The corpus spec: a JSON document that fixes the seed, the provider, the size and the variant mix."""
from __future__ import annotations

import json
import re
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .parity.mutators import ALL_MUTATORS

MAX_COUNT = 10000
MAX_PARITY_COUNT = 10**9  # the parity family streams tenants, so the breach corpus cap does not apply
_AS_OF = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_PROVIDERS = ("m365", "gws")


class SpecError(ValueError):
    """The spec is wrong; the message says which field and why."""


@dataclass(frozen=True)
class Variant:
    kind: str  # clean | single | pair | gap | trap
    signals: tuple[str, ...] = ()
    trap: str | None = None

    @property
    def text(self) -> str:
        if self.kind == "clean":
            return "clean"
        if self.kind == "trap":
            return f"trap:{self.trap}"
        return f"{self.kind}:{'+'.join(self.signals)}"


@dataclass(frozen=True)
class Spec:
    seed: int
    provider: str
    count: int
    as_of: str
    users: tuple[int, int]
    variants: tuple[Variant, ...]

    def variant_for(self, index: int) -> Variant:
        """Tenants take the variants in turn, so a spec of N variants and N tenants builds each exactly once."""
        return self.variants[index % len(self.variants)]


def parse_variant(text: Any, signals: Collection[str], traps: Collection[str]) -> Variant:
    if not isinstance(text, str):
        raise SpecError(f"variant must be a string, got {type(text).__name__}")
    if text == "clean":
        return Variant("clean")
    kind, _, rest = text.partition(":")
    if kind in ("single", "gap"):
        if rest not in signals:
            raise SpecError(f"variant {text!r}: unknown signal {rest!r}")
        return Variant(kind, (rest,))
    if kind == "pair":
        first, _, second = rest.partition("+")
        if first not in signals or second not in signals or first == second:
            raise SpecError(f"variant {text!r}: pair needs two different known signals joined by '+'")
        return Variant("pair", (first, second))
    if kind == "trap":
        if rest not in traps:
            raise SpecError(f"variant {text!r}: unknown trap {rest!r}")
        return Variant("trap", trap=rest)
    raise SpecError(f"variant {text!r}: expected clean, single:<signal>, pair:<a>+<b>, gap:<signal> or trap:<name>")


def parse_spec(raw: Any, signals: Collection[str], traps: Collection[str]) -> Spec:
    if not isinstance(raw, dict):
        raise SpecError("spec must be a JSON object")
    unknown = sorted(set(raw) - {"seed", "provider", "count", "as_of", "users", "variants"})
    if unknown:
        raise SpecError(f"unknown spec fields: {', '.join(unknown)}")
    seed = raw.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise SpecError("seed must be an integer")
    provider = raw.get("provider")
    if provider not in _PROVIDERS:
        raise SpecError(f"provider must be one of {', '.join(_PROVIDERS)}")
    count = raw.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_COUNT:
        raise SpecError(f"count must be an integer from 1 to {MAX_COUNT}")
    as_of = raw.get("as_of")
    if not isinstance(as_of, str) or not _AS_OF.fullmatch(as_of):
        raise SpecError("as_of must be a date written YYYY-MM-DD")
    try:
        datetime.strptime(as_of, "%Y-%m-%d")
    except ValueError as exc:
        raise SpecError("as_of is not a calendar date") from exc
    users = raw.get("users", [20, 40])
    if (
        not isinstance(users, list)
        or len(users) != 2
        or not all(isinstance(n, int) and not isinstance(n, bool) for n in users)
        or not 8 <= users[0] <= users[1] <= 5000
    ):
        raise SpecError("users must be [min, max] integers, 8 or more, min not above max")
    variants = raw.get("variants")
    if not isinstance(variants, list) or not variants:
        raise SpecError("variants must be a non-empty list")
    return Spec(
        seed=seed,
        provider=provider,
        count=count,
        as_of=as_of,
        users=(users[0], users[1]),
        variants=tuple(parse_variant(item, signals, traps) for item in variants),
    )


def load_spec(path: Path, signals: Collection[str], traps: Collection[str]) -> Spec:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SpecError(f"cannot read spec: {exc}") from exc
    return parse_spec(raw, signals, traps)


@dataclass(frozen=True)
class ParitySpec:
    """The parity family: tenants are drawn from ``(seed, index)``, with no variant list and no corpus-size cap."""

    seed: int
    provider: str
    count: int
    as_of: str
    users: tuple[int, int]
    mix: tuple[float, float, float]  # pool, default, boundary
    boosts: tuple[dict[str, Any], ...] = ()
    clean_every: int = 0  # every Nth index draws no boundary mutations; 0 means none do

    def is_clean(self, index: int) -> bool:
        return self.clean_every > 0 and index % self.clean_every == 0


def _mix(raw: Any, where: str) -> tuple[float, float, float]:
    if isinstance(raw, dict):
        unknown = sorted(set(raw) - {"pool", "default", "boundary"})
        if unknown:
            raise SpecError(f"{where}: unknown mix fields: {', '.join(unknown)}")
        raw = [raw.get("pool"), raw.get("default"), raw.get("boundary")]
    if (
        not isinstance(raw, list)
        or len(raw) != 3
        or not all(isinstance(p, (int, float)) and not isinstance(p, bool) and p >= 0 for p in raw)
        or abs(sum(raw) - 1.0) > 1e-9
    ):
        raise SpecError(f"{where}: mix must give pool, default and boundary as non-negative numbers summing to 1")
    return (float(raw[0]), float(raw[1]), float(raw[2]))


def parse_parity_spec(raw: Any) -> ParitySpec:
    if not isinstance(raw, dict):
        raise SpecError("spec must be a JSON object")
    unknown = sorted(set(raw) - {"family", "seed", "provider", "count", "as_of", "users", "mix", "boosts", "clean_every"})
    if unknown:
        raise SpecError(f"unknown spec fields: {', '.join(unknown)}")
    if raw.get("family") != "parity":
        raise SpecError('family must be "parity"')
    seed, provider = raw.get("seed"), raw.get("provider")
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise SpecError("seed must be an integer")
    if provider not in _PROVIDERS:
        raise SpecError(f"provider must be one of {', '.join(_PROVIDERS)}")
    count = raw.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= MAX_PARITY_COUNT:
        raise SpecError(f"count must be an integer from 1 to {MAX_PARITY_COUNT}")
    as_of = raw.get("as_of")
    if not isinstance(as_of, str) or not _AS_OF.fullmatch(as_of):
        raise SpecError("as_of must be a date written YYYY-MM-DD")
    try:
        datetime.strptime(as_of, "%Y-%m-%d")
    except ValueError as exc:
        raise SpecError("as_of is not a calendar date") from exc
    users = raw.get("users", [20, 40])
    if (
        not isinstance(users, list)
        or len(users) != 2
        or not all(isinstance(n, int) and not isinstance(n, bool) for n in users)
        or not 8 <= users[0] <= users[1] <= 5000
    ):
        raise SpecError("users must be [min, max] integers, 8 or more, min not above max")
    clean_every = raw.get("clean_every", 0)
    if not isinstance(clean_every, int) or isinstance(clean_every, bool) or not 0 <= clean_every <= count:
        raise SpecError("clean_every must be an integer from 0 (none) to count")
    boosts = raw.get("boosts", [])
    if not isinstance(boosts, list):
        raise SpecError("boosts must be a list")
    clean: list[dict[str, Any]] = []
    for position, item in enumerate(boosts):
        where = f"boosts[{position}]"
        if not isinstance(item, dict) or set(item) - {"section", "path", "mix", "mutators"}:
            raise SpecError(f"{where}: expected an object with section, path, mix and optional mutators")
        if not isinstance(item.get("section"), str) or not isinstance(item.get("path", ""), str):
            raise SpecError(f"{where}: section and path must be strings")
        mutators = item.get("mutators") or []
        if not isinstance(mutators, list) or any(name not in ALL_MUTATORS for name in mutators):
            raise SpecError(f"{where}: mutators must be names from {', '.join(sorted(ALL_MUTATORS))}")
        clean.append({"section": item["section"], "path": item.get("path", ""), "mix": list(_mix(item.get("mix"), where)), "mutators": list(mutators)})
    return ParitySpec(
        seed=seed, provider=provider, count=count, as_of=as_of, users=(users[0], users[1]),
        mix=_mix(raw.get("mix", [0.4, 0.4, 0.2]), "mix"), boosts=tuple(clean), clean_every=clean_every,
    )


def load_parity_spec(path: Path) -> ParitySpec:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SpecError(f"cannot read spec: {exc}") from exc
    return parse_parity_spec(raw)
