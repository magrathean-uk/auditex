"""Evaluate a package for an ordered batch of offline inputs in one OPA process."""

import json
import re
import subprocess
from pathlib import Path

from .pins import OPA_VERSION

_PATHS = re.compile(r"(?:/[^\s:/]+)+/([A-Za-z0-9_.-]+\.rego)")


def _compact(stderr: str) -> str:
    """OPA's error with directory prefixes dropped, so the file:line and error code survive a length cut."""
    return _PATHS.sub(r"\1", stderr.strip())


def require_pinned_opa(opa: Path) -> None:
    """Raise ``ValueError`` unless the binary itself reports the pinned version, which the evidence then names."""
    try:
        version = subprocess.check_output([str(opa), "version"], text=True, timeout=30)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("the OPA binary does not report a version") from None
    if f"Version: {OPA_VERSION}" not in version.splitlines():
        raise ValueError(f"OPA {OPA_VERSION} is required")


def clock(now_ns: int | None) -> str:
    """The ``with`` clause that replaces upstream's ``time.now_ns()`` with a fixed instant (empty for the wall clock)."""
    if now_ns is None:
        return ""
    if type(now_ns) is not int:
        raise ValueError("now_ns must be an integer")
    return f" with time.now_ns as {now_ns}"


def as_of_ns(as_of: str) -> int:
    """A spec's ``as_of`` date as the instant our side evaluates at (12:00 UTC, ``synth_tenants.core.as_of_instant``
    and ``--as-of``), in nanoseconds since the epoch."""
    from datetime import UTC, datetime
    moment = datetime.strptime(as_of, "%Y-%m-%d").replace(hour=12, tzinfo=UTC)
    return int(moment.timestamp()) * 1_000_000_000


def evaluate(opa: Path, package: str, rego_paths: list[Path], tenants: list[dict], *,
             v0_compatible: bool = False, timeout: int = 120, now_ns: int | None = None) -> list[list[dict]]:
    """Return each input's complete Rego rows in input order, preserving empty sets. ``now_ns`` pins the clock
    upstream reads (``time.now_ns()``, ScubaGoggles' 2SV enforcement date) to one instant instead of the wall clock."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", package):
        raise ValueError("invalid Rego package")
    if not tenants:
        return []
    # An array comprehension preserves the index even if a package returns an empty set.
    query = f"[rows | tenant := input.tenants[_]; rows := data.{package}.tests with input as tenant{clock(now_ns)}]"
    command = [str(opa), "eval", "--format", "values", "--stdin-input"]
    if v0_compatible:
        command.append("--v0-compatible")
    for path in rego_paths:
        command.extend(["--data", str(path)])
    command.append(query)
    proc = subprocess.run(command, input=json.dumps({"tenants": tenants}, allow_nan=False),
                          capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode:
        raise RuntimeError(f"OPA eval failed: {_compact(proc.stderr)}")
    try:
        result = json.loads(proc.stdout)[0]
        if not isinstance(result, list) or len(result) != len(tenants):
            raise ValueError("unexpected number of results")
        if any(not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows)
               for rows in result):
            raise ValueError("unexpected result rows")
    except (IndexError, TypeError, ValueError) as exc:
        raise ValueError("invalid OPA result") from exc
    return result
