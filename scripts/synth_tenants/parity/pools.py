"""Value pools harvested at run time from the pinned vectors (plan D5). Nothing here is ever written to the repo.

A pool is keyed by ``(section, path)``: ``path`` walks the section value with ``.key`` for dict members and ``[]`` for
list elements. Scalars are recorded at their own path; lists and dicts of 1,500 characters or fewer are recorded whole,
so a draw can take a realistic row or list as well as a lone value. Each key keeps at most ``cap`` distinct values,
chosen by hash rank, so the pool does not depend on the order the vectors were read.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
GWS_FIXTURES = REPO / "tests" / "fixtures" / "gws-value-rules"
M365_SAMPLE = REPO / "tests" / "fixtures" / "value-rules" / "vectors-v391-sample.jsonl.xz"
M365_SAMPLE_MANIFEST = REPO / "tests" / "fixtures" / "value-rules" / "manifest-v391-sample.json"
KIT_ENV = "AUDITEX_TEST_VALUE_RULE_VECTORS_V391"
# The replay kit pins, as in docs/development/runbook.md; the kit is refused when any file differs.
KIT_HASHES = {
    "vectors.jsonl": "3515b6facbac73091ef43bfa51b746e9265ac508909103ffcc016a5dab92cf4e",
    "a2-vectors.jsonl": "0351259550c0a87d27d65cfac8f98b8547334cbd1d94321af244ad06b622ac0b",
    "a2-label-overrides.jsonl": "74639d1775267bb7d8e3d7cdf777b5eac4449e636ec383c16e21f79b3d8e1fa1",
}
# Training-side and constructed kit rows only: held-out test, frozen, diagnostic and dropped rows never feed a pool.
KIT_SOURCE_KINDS = frozenset({
    "constructed", "pack-train", "pack-validation", "packlic-train", "pbi-pack-train",
    "pbi-pack-validation", "aad-pack-train", "a2-constructed",
})
DEFAULT_CAP = 48
WHOLE_LIMIT = 1500


class PoolError(ValueError):
    """A pool source is missing or does not match its pin."""


def _canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _rank(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def walk(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Every ``(path, node)`` under ``value``; scalars always, containers when small enough to pool whole."""
    if isinstance(value, dict):
        if path and len(_canon(value)) <= WHOLE_LIMIT:
            yield path, value
        wide = len(value) > 8  # keyed-by-id maps (users, domains) would make one path per key
        for key, item in value.items():
            yield from walk(item, f"{path}.{'{}' if wide else key}" if path else ("{}" if wide else str(key)))
    elif isinstance(value, list):
        if path and len(_canon(value)) <= WHOLE_LIMIT:
            yield path, value
        for item in value:
            yield from walk(item, f"{path}[]")
    else:
        yield path, value


class Pools:
    """Distinct values per ``(section, path)``, bounded and order-independent."""

    def __init__(self, cap: int = DEFAULT_CAP) -> None:
        self.cap = cap
        self._values: dict[tuple[str, str], dict[str, str]] = {}  # key -> {rank: canonical json}
        self.sources: list[str] = []
        self._cache: dict[tuple[str, str], list[str]] = {}
        self._digest: str | None = None

    def add(self, section: str, path: str, value: Any) -> None:
        text = _canon(value)
        bucket = self._values.setdefault((section, path), {})
        rank = _rank(text)
        if rank in bucket:  # the pool already holds this value, so nothing changes
            return
        bucket[rank] = text
        if len(bucket) > 2 * self.cap:
            for rank in sorted(bucket)[self.cap :]:
                del bucket[rank]
        self._cache.pop((section, path), None)
        self._digest = None

    def add_sections(self, sections: dict[str, Any]) -> None:
        for section, value in sections.items():
            for path, node in walk(value):
                self.add(section, path, node)

    def values(self, section: str, path: str) -> list[str]:
        """The canonical-JSON values for a key, in rank order (stable)."""
        key = (section, path)
        if key not in self._cache:
            bucket = self._values.get(key, {})
            self._cache[key] = [bucket[r] for r in sorted(bucket)[: self.cap]]
        return self._cache[key]

    def keys(self) -> list[tuple[str, str]]:
        return sorted(self._values)

    def digest(self) -> str:
        """Identifies the pool content; written into every tenant so a regeneration against other pools is caught.
        Kept until ``add`` changes the pool."""
        if self._digest is None:
            h = hashlib.sha256()
            for section, path in self.keys():
                h.update(_canon([section, path, self.values(section, path)]).encode("ascii"))
            self._digest = h.hexdigest()[:16]
        return self._digest


def _rows(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    for line in lines:
        line = line.strip()
        if line:
            yield json.loads(line)


def load_gws(pools: Pools, fixtures: Path = GWS_FIXTURES) -> int:
    """Add the GWS value-rule fixture rows; returns the number of rows read."""
    files = sorted(fixtures.glob("*.jsonl"))
    if not files:
        raise PoolError(f"no GWS fixtures under {fixtures.name}")
    count = 0
    for file in files:
        with file.open(encoding="utf-8") as handle:
            for row in _rows(handle):
                pools.add_sections(row.get("sections") or {})
                count += 1
    pools.sources.append(f"gws-fixtures:{count}")
    return count


def load_m365_sample(pools: Pools, sample: Path = M365_SAMPLE, manifest: Path = M365_SAMPLE_MANIFEST) -> int:
    """Add the committed v3.9.1 sample rows, after checking their sha256 against the sample manifest."""
    data = sample.read_bytes()
    expected = json.loads(manifest.read_text(encoding="utf-8")).get("sample_sha256")
    if hashlib.sha256(data).hexdigest() != expected:
        raise PoolError("v3.9.1 sample does not match its manifest sha256")
    count = 0
    for row in _rows(lzma.decompress(data).decode("utf-8").splitlines()):
        pools.add_sections(row.get("sections") or {})
        count += 1
    pools.sources.append(f"m365-sample:{count}")
    return count


def check_kit(vectors: Path, pins: dict[str, str] | None = None) -> None:
    """Refuse the kit unless every file exists beside ``vectors`` and matches its pinned sha256, as the replay does."""
    for name, pin in (KIT_HASHES if pins is None else pins).items():
        file = vectors if name == "vectors.jsonl" else vectors.parent / name
        if not file.is_file():
            raise PoolError(f"replay kit file missing: {name}")
        digest = hashlib.sha256()
        with file.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
        if digest.hexdigest() != pin:
            raise PoolError(f"replay kit hash mismatch for {name}")


def load_m365_kit(pools: Pools, vectors: Path, pins: dict[str, str] | None = None) -> int:
    """Add the replay kit's training-side rows (never read at import, never copied); returns the rows used."""
    check_kit(vectors, pins)
    count = 0
    with vectors.open(encoding="utf-8") as handle:
        for row in _rows(handle):
            if row.get("source_kind") in KIT_SOURCE_KINDS:
                pools.add_sections(row.get("sections") or {})
                count += 1
    pools.sources.append(f"m365-kit:{count}")
    return count


def load_pools(provider: str, *, cap: int = DEFAULT_CAP, environ: dict[str, str] | None = None) -> Pools:
    """The pools for a provider: GWS fixtures; or the M365 sample plus the replay kit when ``KIT_ENV`` names it."""
    pools = Pools(cap)
    if provider == "gws":
        load_gws(pools)
        return pools
    load_m365_sample(pools)
    kit = (os.environ if environ is None else environ).get(KIT_ENV)
    if kit:
        path = Path(kit)
        if not path.is_file():
            raise PoolError(f"{KIT_ENV} names a missing file")
        load_m365_kit(pools, path)
    return pools
