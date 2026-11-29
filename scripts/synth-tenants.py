#!/usr/bin/env python3
"""Build a synthetic tenant corpus with planted breach signals, traps and gaps (local files only, no network).

    python3 scripts/synth-tenants.py build --spec spec.json --out corpus-dir

The output directory must not exist or must be empty. Each tenant gets ``sample.json`` (an offline replay sample),
``labels.json`` and ``meta.json``; the corpus gets a ``SHA256SUMS``. The same spec gives byte-identical output.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.core import write_corpus  # noqa: E402
from synth_tenants.spec import SpecError, load_spec  # noqa: E402

from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(prog="synth-tenants", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", allow_abbrev=False, help="Write a corpus from a spec.")
    build.add_argument("--spec", required=True, type=Path, help="Corpus spec (JSON).")
    build.add_argument("--out", required=True, type=Path, help="Output directory (absent or empty).")
    return parser


def provider_module(path: Path):
    """The generator for the spec's ``provider``; a spec that cannot be read is reported by ``load_spec``."""
    try:
        provider = json.loads(path.read_text(encoding="utf-8")).get("provider")
    except (OSError, ValueError, AttributeError):
        provider = None
    return gws if provider == "gws" else m365


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        module = provider_module(args.spec)
        spec = load_spec(args.spec, module.signal_ids(), module.trap_names())
        if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
            raise SpecError(f"output directory {args.out} must be absent or empty")
        tenants = module.generate(spec)
    except (SpecError, ValueError) as exc:
        print(f"synth-tenants: {exc}", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    write_corpus(args.out, tenants)
    print(f"wrote {len(tenants)} tenants to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
