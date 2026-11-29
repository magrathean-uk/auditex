"""Shards: ``--shard i/n`` takes a contiguous slice of the index range ``0..count``; the n slices partition it exactly."""
from __future__ import annotations

import re

_SHARD = re.compile(r"(\d+)/(\d+)")


def parse_shard(text: str) -> tuple[int, int]:
    match = _SHARD.fullmatch(text)
    if not match:
        raise ValueError(f"shard {text!r}: expected i/n, for example 0/8")
    i, n = int(match[1]), int(match[2])
    if n < 1 or i >= n:
        raise ValueError(f"shard {text!r}: need n of at least 1 and i below n")
    return i, n


def shard_range(count: int, i: int, n: int) -> range:
    """Indexes of shard ``i`` of ``n``; sizes differ by at most one and nothing is skipped or repeated."""
    return range(count * i // n, count * (i + 1) // n)
