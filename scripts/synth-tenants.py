#!/usr/bin/env python3
"""Build a synthetic tenant corpus with planted breach signals, traps and gaps (local files only, no network).

    python3 scripts/synth-tenants.py build --spec spec.json --out corpus-dir
    python3 scripts/synth-tenants.py parity --spec parity-small.json --provider gws [--shard 0/8] [--out tenants.jsonl]

The output directory must not exist or must be empty. Each tenant gets ``sample.json`` (an offline replay sample),
``labels.json`` and ``meta.json``; the corpus gets a ``SHA256SUMS``. The same spec gives byte-identical output.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.core import write_corpus  # noqa: E402
from synth_tenants.parity import model as parity_model  # noqa: E402
from synth_tenants.parity.pools import PoolError, load_pools  # noqa: E402
from synth_tenants.parity.shard import parse_shard, shard_range  # noqa: E402
from synth_tenants.spec import SpecError, load_spec, parse_parity_spec  # noqa: E402

from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(prog="synth-tenants", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", allow_abbrev=False, help="Write a corpus from a spec.")
    build.add_argument("--spec", required=True, type=Path, help="Corpus spec (JSON).")
    build.add_argument("--out", required=True, type=Path, help="Output directory (absent or empty).")
    parity = commands.add_parser(
        "parity", allow_abbrev=False, help="Stream parity tenant models as JSON lines (one tenant per line)."
    )
    parity.add_argument("--spec", required=True, type=Path, help="Parity spec (JSON): one spec, or a file with a 'specs' list.")
    parity.add_argument("--provider", choices=("m365", "gws"), help="Which spec to use when the file holds several.")
    parity.add_argument("--shard", default="0/1", help="Slice i/n of the index range (default 0/1, all of it).")
    parity.add_argument("--out", default="-", help="Output file, or - for standard output (default).")
    return parser


def _parity_spec(path: Path, provider: str | None):
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SpecError(f"cannot read spec: {exc}") from exc
    if isinstance(raw, dict) and isinstance(raw.get("specs"), list):
        found = [item for item in raw["specs"] if isinstance(item, dict) and provider in (None, item.get("provider"))]
        if len(found) != 1:
            raise SpecError(f"the file holds {len(found)} matching specs; pass --provider")
        raw = found[0]
    return parse_parity_spec(raw)


def run_parity(args: argparse.Namespace) -> int:
    spec = _parity_spec(args.spec, args.provider)
    shard = shard_range(spec.count, *parse_shard(args.shard))
    pools = load_pools(spec.provider)
    loaded = parity_model.load_builders()
    if not parity_model.REGISTRY.entries(spec.provider):
        print(f"synth-tenants: no section builders for {spec.provider}; tenants will be empty", file=sys.stderr)
    with contextlib.ExitStack() as stack:
        out = sys.stdout if args.out == "-" else stack.enter_context(open(args.out, "w", encoding="ascii", newline="\n"))
        for index in shard:
            out.write(parity_model.build_model(spec, index, pools).line() + "\n")
    ids = parity_model.pool_ids(spec.provider, pools)
    teams = f" teams-pools {ids['teams_pool_id']}" if "teams_pool_id" in ids else ""
    print(
        f"parity {spec.provider} seed {spec.seed} indexes {shard.start}..{shard.stop - 1} pools {ids['pool_id']}{teams}"
        f" sources {','.join(pools.sources)} builders {','.join(loaded) or 'built-in'}",
        file=sys.stderr,
    )
    return 0


def provider_module(path: Path):
    """The generator for the spec's ``provider``; a spec that cannot be read is reported by ``load_spec``."""
    try:
        provider = json.loads(path.read_text(encoding="utf-8")).get("provider")
    except (OSError, ValueError, AttributeError):
        provider = None
    return gws if provider == "gws" else m365


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "parity":
        try:
            return run_parity(args)
        except (SpecError, PoolError, ValueError) as exc:
            print(f"synth-tenants: {exc}", file=sys.stderr)
            return 2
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
