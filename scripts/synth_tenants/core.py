"""Deterministic helpers shared by the provider generators: seeding, ids, dates, labels and corpus writing."""
from __future__ import annotations

import hashlib
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


def tenant_rng(seed: int | str, index: int) -> random.Random:
    """One independent stream per tenant, so (seed, index) alone reproduces a tenant."""
    return random.Random(f"{seed}:{index}")


def new_guid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def as_of_instant(value: str) -> datetime:
    """``YYYY-MM-DD`` as 12:00 UTC on that day, the same instant ``--as-of`` pins."""
    return datetime.strptime(value, "%Y-%m-%d").replace(hour=12, tzinfo=UTC)


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def days_before(anchor: datetime, days: float, rng: random.Random | None = None) -> datetime:
    """``days`` before ``anchor``; with ``rng`` the time of day varies, so stamps do not all land on 12:00."""
    jitter = timedelta(seconds=rng.randrange(-5 * 3600, 5 * 3600)) if rng is not None else timedelta()
    return anchor - timedelta(days=days) + jitter


@dataclass
class Labels:
    """What the generator planted in one tenant. The proof harness reads this and nothing else about the plants."""

    plants: list[dict[str, Any]] = field(default_factory=list)
    traps: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    stubs: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"plants": self.plants, "traps": self.traps, "gaps": self.gaps, "stubs": self.stubs}


def dumps(value: Any) -> str:
    """Canonical JSON: sorted keys, two-space indent, ASCII, trailing newline. Byte-identical for equal input."""
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_corpus(out: Path, tenants: list[tuple[str, dict[str, Any]]]) -> None:
    """Write ``<tenant>/<file>.json`` for each tenant and a sorted ``SHA256SUMS`` over every file."""
    lines: list[str] = []
    for name, files in sorted(tenants, key=lambda item: item[0]):
        directory = out / name
        directory.mkdir(parents=True)
        for filename in sorted(files):
            data = dumps(files[filename]).encode("ascii")
            (directory / filename).write_bytes(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}/{filename}")
    (out / "SHA256SUMS").write_text("\n".join(sorted(lines, key=lambda line: line.split("  ", 1)[1])) + "\n", encoding="ascii")
