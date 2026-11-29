"""Evaluate a package for an ordered batch of offline inputs in one OPA process."""

import json
import re
import subprocess
from pathlib import Path

_PATHS = re.compile(r"(?:/[^\s:/]+)+/([A-Za-z0-9_.-]+\.rego)")


def _compact(stderr: str) -> str:
    """OPA's error with directory prefixes dropped, so the file:line and error code survive a length cut."""
    return _PATHS.sub(r"\1", stderr.strip())


def evaluate(opa: Path, package: str, rego_paths: list[Path], tenants: list[dict], *,
             v0_compatible: bool = False, timeout: int = 120) -> list[list[dict]]:
    """Return each input's complete Rego rows in input order, preserving empty sets."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", package):
        raise ValueError("invalid Rego package")
    if not tenants:
        return []
    # An array comprehension preserves the index even if a package returns an empty set.
    query = f"[rows | tenant := input.tenants[_]; rows := data.{package}.tests with input as tenant]"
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
