#!/usr/bin/env python3
"""Build or regenerate the independent Microsoft 365 acceptance replay kit."""

from __future__ import annotations

import hashlib
import json
import lzma
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from azure_tenant_audit.argument_parser import build_argument_parser

if TYPE_CHECKING:
    from scuba_parity.sweep import Views
    from synth_tenants.spec import ParitySpec

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/value-rules"
MANIFEST = FIXTURES / "replay-kit-v1.json"
CONTRACT_VECTORS = "vectors-v391-sample.jsonl.xz"
STAGED_VECTORS = tuple(f"vectors-{stage}.jsonl.xz" for stage in ("v2", "v39", "s4", "s5", "s6", "s7", "s8", "s9"))
A2_VECTORS = "a2-vectors.jsonl"
A2_OVERRIDES = "a2-label-overrides.jsonl"
ORACLE_CASES = "scubagear-oracle-v1.jsonl.xz"
DIVERGENCES = "scuba-parity-divergences.json"
SOURCES = {
    **{name: FIXTURES / name for name in (CONTRACT_VECTORS, *STAGED_VECTORS, ORACLE_CASES)},
    A2_VECTORS: FIXTURES / "vectors-a2-constructed.jsonl",
    A2_OVERRIDES: FIXTURES / "label-overrides-a2-s9.jsonl",
    DIVERGENCES: ROOT / "scripts" / DIVERGENCES,
}
ORACLE_SPEC = {
    "family": "parity", "seed": 207391, "provider": "m365", "count": 24, "as_of": "2026-12-15",
    "users": [10, 20], "mix": {"pool": 0.4, "default": 0.4, "boundary": 0.2}, "clean_every": 5,
}


def _payloads(sources: dict[str, Path]) -> dict[str, bytes]:
    """The trusted pins come from this checkout, never from the supplied kit."""
    pins = json.loads(MANIFEST.read_bytes())["sha256"]
    if set(pins) != set(sources):
        raise ValueError("replay kit manifest entries do not match the required files")
    payloads = {}
    for name, path in sources.items():
        if not path.is_file():
            raise ValueError(f"replay kit file missing: {name}")
        payload = path.read_bytes()
        if hashlib.sha256(payload).hexdigest() != pins[name]:
            raise ValueError(f"replay kit hash mismatch: {name}")
        payloads[name] = payload
    return payloads


def verify(directory: Path) -> dict[str, bytes]:
    if not (directory / "manifest.json").is_file() or (directory / "manifest.json").read_bytes() != MANIFEST.read_bytes():
        raise ValueError("replay kit manifest differs from the reviewed manifest")
    return _payloads({name: directory / name for name in SOURCES})


def build(directory: Path) -> None:
    payloads = _payloads(SOURCES)
    directory.mkdir()
    try:
        for name, payload in payloads.items():
            (directory / name).write_bytes(payload)
        (directory / "manifest.json").write_bytes(MANIFEST.read_bytes())
    except OSError:
        shutil.rmtree(directory)
        raise


def v1_oracle_exports(spec: ParitySpec) -> list[Views]:
    """Build the synthetic inputs used by the v1 ScubaGear reference archive."""
    from scuba_parity import sweep
    from synth_tenants.parity import m365_aad, model
    from synth_tenants.parity.pools import Pools, load_m365_sample

    pools = Pools()
    load_m365_sample(pools)
    render = sweep.module_renderer("m365")
    exports = [render(model.build_model(spec, index, pools, facts=m365_aad.V1_ROLES)) for index in range(spec.count)]
    # V1 predates the command recorded for a Teams app settings read. Recreate that input before OPA
    # evaluates it. Leave any other generator change visible to the archive comparison.
    for view in exports:
        if not view.export:
            raise ValueError("synthetic replay input has no Microsoft 365 export")
        if view.export.get("teams_successful_commands") == ["Get-Mock", "Get-M365UnifiedTenantSettings"]:
            view.export["teams_successful_commands"] = ["Get-Mock"]
    return exports


def freeze_oracle(opa: Path, scubagear: Path) -> bytes:
    """Generate fresh synthetic inputs and label them exclusively with pinned ScubaGear Rego."""
    from scuba_parity import sweep
    from scuba_parity.opa_batch import as_of_ns, require_pinned_opa
    from scuba_parity.pins import SCUBAGEAR_COMMIT
    from synth_tenants.spec import parse_parity_spec

    require_pinned_opa(opa)
    revision = subprocess.check_output(["git", "-C", str(scubagear), "rev-parse", "HEAD"], text=True, timeout=15)
    if revision.strip() != SCUBAGEAR_COMMIT:
        raise ValueError(f"replay kit requires ScubaGear {SCUBAGEAR_COMMIT}")
    changes = subprocess.check_output(
        ["git", "-C", str(scubagear), "status", "--porcelain", "--untracked-files=all", "--ignored=matching",
         "--", "PowerShell/ScubaGear/Rego"], text=True, timeout=15,
    )
    if changes.strip():
        raise ValueError("replay kit requires the unmodified pinned Rego source tree")

    spec = parse_parity_spec(ORACLE_SPEC)
    exports = v1_oracle_exports(spec)
    oracle = sweep.m365_upstream(opa, scubagear, as_of_ns(spec.as_of))
    rows = []
    for index, (view, gold) in enumerate(zip(exports, oracle(exports), strict=True)):
        if isinstance(gold, sweep.Failure) or not gold:
            raise ValueError(f"ScubaGear oracle could not label input {index}")
        rows.append({"index": index, "input": view.export,
                     "gold": {policy: result.klass for policy, result in gold.items()}})
    return lzma.compress(b"".join(
        (json.dumps(row, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode()
        for row in rows
    ), preset=6)


def main() -> None:
    parser = build_argument_parser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build").add_argument("destination", type=Path)
    commands.add_parser("verify").add_argument("destination", type=Path)
    oracle = commands.add_parser("freeze-oracle")
    oracle.add_argument("destination", type=Path)
    oracle.add_argument("--opa", type=Path, required=True)
    oracle.add_argument("--scubagear", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(args.destination)
        elif args.command == "verify":
            verify(args.destination)
        else:
            payload = freeze_oracle(args.opa.resolve(), args.scubagear.resolve())
            with args.destination.open("xb") as handle:
                handle.write(payload)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"replay kit: {exc}\n")


if __name__ == "__main__":
    main()
