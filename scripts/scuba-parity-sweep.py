#!/usr/bin/env python3
"""SCuBA parity sweep: judge generated tenants with Auditex and with the pinned CISA tools; internal, not shipped.

    scuba-parity-sweep.py run    --spec parity-small.json --provider gws --shard 0/8 --out DIR [--limit N]
    scuba-parity-sweep.py report --out DIR [--minimise N] [--rego-coverage] [--unreachable FILE]

``run`` writes one shard (counts per policy, cell and CISA class, every non-agreement and harness row, timings) under
``DIR/<provider>/shard-I-of-N``. ``report`` merges every shard under DIR, clusters the rows, optionally minimises a
reproducer per cluster and measures Rego line coverage on a 1% sample, and writes ``clusters.json``, ``coverage.json``,
``summary.json`` and ``summary.md``. Tenants are never stored; they regenerate from the spec's seed and index.

Local files only; upstream runs offline (batched OPA, the ScubaGoggles driver in its own network-blocked subprocess).
The checkouts, OPA and the driver venv come from flags or AUDITEX_TEST_SCUBAGEAR, AUDITEX_TEST_SCUBAGOGGLES,
AUDITEX_TEST_SCUBAGOGGLES_VENV and AUDITEX_TEST_OPA. No flag here carries a secret.

Exit codes: 0 done; 1 ``report --strict`` found an open item or a run that is not publishable; 2 unusable input.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scuba_parity import cluster as clustering  # noqa: E402
from scuba_parity import coverage, summary, sweep  # noqa: E402
from scuba_parity.pins import (  # noqa: E402
    GOGGLES_REGO_SHA256,
    OPA_VERSION,
    SCUBAGEAR_COMMIT,
    SCUBAGOGGLES_COMMIT,
)
from synth_tenants.parity import model as pmodel  # noqa: E402
from synth_tenants.parity.pools import PoolError, load_pools  # noqa: E402
from synth_tenants.parity.shard import parse_shard  # noqa: E402
from synth_tenants.spec import SpecError, parse_parity_spec  # noqa: E402

from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402

DIVERGENCE_FILE = Path(__file__).with_name("scuba-parity-divergences.json")
PROVIDERS = ("m365", "gws")
SAMPLE_EVERY = coverage.SAMPLE_EVERY


class SweepError(Exception):
    """An unusable input; the message never carries tenant data."""


def build_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(prog="scuba-parity-sweep", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    def tools(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--opa", type=Path, default=os.getenv("AUDITEX_TEST_OPA"), help="pinned OPA 1.20.2 binary")
        sub.add_argument("--scubagear", type=Path, default=os.getenv("AUDITEX_TEST_SCUBAGEAR"),
                         help="ScubaGear checkout at the pinned commit")
        sub.add_argument("--scubagoggles", type=Path, default=os.getenv("AUDITEX_TEST_SCUBAGOGGLES"),
                         help="ScubaGoggles checkout at the pinned commit")
        sub.add_argument("--goggles-venv", type=Path, default=os.getenv("AUDITEX_TEST_SCUBAGOGGLES_VENV"),
                         help="the driver venv built by goggles_driver.py venv")

    run = commands.add_parser("run", allow_abbrev=False, help="judge one shard of a parity spec")
    run.add_argument("--spec", type=Path, required=True, help="parity spec JSON: one spec, or a file with 'specs'")
    run.add_argument("--provider", choices=PROVIDERS, required=True)
    run.add_argument("--shard", default="0/1", help="slice i/n of the index range (default 0/1)")
    run.add_argument("--out", type=Path, required=True, help="sweep directory (shards of one run share it)")
    run.add_argument("--limit", type=int, help="judge only the first N tenants of the shard (pilots, tests)")
    run.add_argument("--batch", type=int, default=200, help="tenants per upstream batch (default 200)")
    run.add_argument("--other-every", type=int, default=1,
                     help="run lane B on every Nth tenant index (default 1: all)")
    tools(run)
    report = commands.add_parser("report", allow_abbrev=False, help="merge shards, cluster, minimise, summarise")
    report.add_argument("--out", type=Path, required=True)
    report.add_argument("--minimise", type=int, default=0, metavar="N",
                        help="write a minimised reproducer for the N largest open clusters of each provider")
    report.add_argument("--minimise-tests", type=int, default=150, help="pipeline runs allowed per reproducer")
    report.add_argument("--rego-coverage", action="store_true", help="measure Rego line coverage on a 1%% sample")
    report.add_argument("--unreachable", type=Path,
                        help="cells known unreachable: scripts/scuba-parity-unreachable.json (or a JSON list of "
                             "'policy|verdict/reason' strings)")
    report.add_argument("--strict", action="store_true", help="exit 1 when any item is open or the run is not publishable")
    combine = commands.add_parser("coverage", allow_abbrev=False,
                                  help="cell coverage over several reports' cell-hits.json (pass 1 plus pass 2, plan D6)")
    combine.add_argument("--hits", type=Path, nargs="+", required=True, help="cell-hits.json files written by report")
    combine.add_argument("--unreachable", type=Path, help="the unreachable list (scripts/scuba-parity-unreachable.json)")
    combine.add_argument("--write", type=Path, required=True, help="the combined coverage JSON to write")
    tools(report)
    return parser


def load_spec(path: Path, provider: str) -> tuple[dict[str, Any], Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SweepError("the spec cannot be read") from None
    if isinstance(raw, dict) and isinstance(raw.get("specs"), list):
        found = [item for item in raw["specs"] if isinstance(item, dict) and item.get("provider") == provider]
        if len(found) != 1:
            raise SweepError(f"the spec file holds {len(found)} specs for {provider}")
        raw = found[0]
    try:
        spec = parse_parity_spec(raw)
    except SpecError as exc:
        raise SweepError(f"spec: {exc}") from None
    if spec.provider != provider:
        raise SweepError("the spec is for another provider")
    return raw, spec


def load_divergences() -> list[dict[str, Any]]:
    from scuba_parity.compare import validate_divergence_entries
    try:
        document = json.loads(DIVERGENCE_FILE.read_text(encoding="utf-8"))
        validate_divergence_entries(document["entries"], document["sources"])
    except (OSError, ValueError, KeyError, TypeError):
        raise SweepError("the divergence map is invalid") from None
    return document["entries"]


def pins() -> dict[str, str]:
    from auditex.scubagear_prune_proof import REGO_SHA256
    table = json.dumps({"gear": sorted(REGO_SHA256.items()), "goggles": sorted(GOGGLES_REGO_SHA256.items())})
    return {"scubagear": SCUBAGEAR_COMMIT[:12], "scubagoggles": SCUBAGOGGLES_COMMIT[:8], "opa": OPA_VERSION,
            "rego_sha256": hashlib.sha256(table.encode()).hexdigest()[:16], "upstream_clock": "spec as_of 12:00 UTC"}


def _need(value: Path | None, what: str) -> Path:
    if value is None:
        raise SweepError(f"{what} is needed (flag or environment variable)")
    return Path(value)


def make_backends(provider: str, spec: Any, args: argparse.Namespace) -> sweep.Backends:
    try:
        return sweep.real_backends(provider, spec, opa=_need(args.opa, "OPA"),
                                   scubagear=args.scubagear, scubagoggles=args.scubagoggles,
                                   goggles_venv=args.goggles_venv)
    except (ValueError, OSError) as exc:
        raise SweepError(str(exc)) from None


def _json_write(path: Path, document: Any) -> None:
    path.write_text(json.dumps(document, sort_keys=True, indent=1) + "\n", encoding="utf-8")


def _hold_header(held: Path, header: dict[str, Any]) -> None:
    """Write the sweep's run header, or check the one already there names the same spec, pins, pools and builders.

    Shards of one provider start together and share this file, so it appears whole or not at all: written to a
    private temporary first, then claimed with a hard link, which fails if another shard got there first."""
    if not held.exists():
        fd, temporary = tempfile.mkstemp(prefix=f".{held.name}.", suffix=".tmp", dir=held.parent)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write((json.dumps(header, sort_keys=True, indent=1) + "\n").encode("utf-8"))
            try:
                os.link(temporary, held)
            except FileExistsError:
                pass
            except OSError:  # storage without hard links: an atomic replace, same bytes from every shard
                os.replace(temporary, held)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)
    if json.loads(held.read_text(encoding="utf-8")) != header:
        raise SweepError("this sweep directory holds a run with another spec, pins, pools or builders")


def run_command(args: argparse.Namespace) -> int:
    raw, spec = load_spec(args.spec, args.provider)
    shard, shards = parse_shard(args.shard)
    try:
        pools = load_pools(spec.provider)
    except PoolError as exc:
        raise SweepError(f"pools: {exc}") from None
    builders = pmodel.load_builders()
    backends = make_backends(args.provider, spec, args)
    header = {"spec": raw, "pins": pins(), **pmodel.pool_ids(spec.provider, pools), "builders": builders}
    args.out.mkdir(parents=True, exist_ok=True)
    _hold_header(args.out / f"run-{args.provider}.json", header)
    shard_dir = args.out / args.provider / f"shard-{shard}-of-{shards}"
    if shard_dir.exists() and any(shard_dir.iterdir()):
        raise SweepError("the shard directory is not empty")
    aggregate = sweep.run_shard(spec, shard, shards, backends, shard_dir, entries=load_divergences(), limit=args.limit,
                                pools=pools, batch=args.batch, other_every=args.other_every)
    print(json.dumps({"provider": args.provider, "shard": args.shard, "tenants": aggregate["tenants"],
                      "rendered": aggregate["rendered"], "unrenderable": aggregate["unrenderable"],
                      "harness": aggregate["harness"], "upstream_errors": aggregate["upstream_errors"],
                      "invalid_bundles": aggregate["invalid_bundles"],
                      "lane_b_differences": aggregate["lane_b_differences"]},
                     sort_keys=True))
    return 0


def _rows(directory: Path) -> Iterator[dict[str, Any]]:
    """The rows of every shard, one at a time: a full sweep keeps more of them than should sit in memory."""
    for path in sorted(directory.glob("shard-*/rows.jsonl")):
        with path.open(encoding="utf-8") as lines:
            for line in lines:
                if line != "\n":
                    yield json.loads(line)


def shards_complete(directory: Path) -> bool:
    """Whether the shards that wrote their counts are 0..n-1 of one n."""
    found = [parse_shard(path.parent.name.removeprefix("shard-").replace("-of-", "/"))
             for path in directory.glob("shard-*/aggregate.json")]
    return len({n for _, n in found}) == 1 and sorted(i for i, _ in found) == list(range(found[0][1]))


def _recorded_ids(header: dict[str, Any]) -> dict[str, Any]:
    return {key: header[key] for key in ("pool_id", "teams_pool_id") if key in header}


def _run_header(path: Path) -> dict[str, Any]:
    """A recorded run header. The report names what the run recorded, so a header that cannot say it is refused."""
    try:
        header = json.loads(path.read_text(encoding="utf-8"))
        provider = path.stem.removeprefix("run-")
        pinned = header["pins"]
        if (provider not in PROVIDERS or parse_parity_spec(header["spec"]).provider != provider
                or not isinstance(header["pool_id"], str) or not header["pool_id"]
                or not isinstance(header["builders"], list) or not isinstance(pinned, dict) or not pinned
                or not all(isinstance(value, str) and value for value in pinned.values())):
            raise ValueError("header")
    except (OSError, ValueError, KeyError, TypeError, SpecError):
        raise SweepError(f"{path.name} is not a usable run header") from None
    return header


def _recorded_pins(headers: dict[str, dict[str, Any]]) -> dict[str, str]:
    """The pins every run of this report recorded; the report has one set of them."""
    recorded = [header["pins"] for header in headers.values()]
    if any(held != recorded[0] for held in recorded):
        raise SweepError("the runs recorded different pins; report each provider from its own sweep directory")
    return recorded[0]


def _run_pools(header: dict[str, Any]) -> Any:
    """The pools that regenerate a recorded run's tenants, refused when they, the pins or the builders are not the ones
    the run recorded: the regenerated tenants, or the answers on them, would be another run's."""
    provider = header["spec"]["provider"]
    try:
        pools = load_pools(provider)
    except PoolError as exc:
        raise SweepError(f"pools: {exc}") from None
    checks = (
        ("pools", pmodel.pool_ids(provider, pools) == _recorded_ids(header)),
        ("pins", pins() == header["pins"]),
        ("builders", pmodel.load_builders() == header["builders"]),
    )
    changed = [name for name, same in checks if not same]
    if changed:
        raise SweepError(f"{provider}: the run recorded other {', '.join(changed)}; its tenants cannot be judged again")
    return pools


def _regenerated(spec: Any, indexes: list[int], pools: Any, backends: sweep.Backends) -> list[Any]:
    """Views of the sample tenants, regenerated from the spec; tenants that fail to render are skipped."""
    views = []
    for index in indexes:
        try:
            views.append(backends.render(pmodel.build_model(spec, index, pools)))
        except Exception:  # noqa: BLE001 - a harness row already records it
            continue
    return [v for v in views if getattr(v, backends.needs) is not None]


def rego_lines(provider: str, spec: Any, args: argparse.Namespace, backends: sweep.Backends, pools: Any) -> dict[str, Any]:
    """Rego line coverage on every 100th tenant of the spec, one batched ``opa eval --coverage`` per package."""
    views = _regenerated(spec, list(range(0, spec.count, SAMPLE_EVERY)), pools, backends)
    opa = _need(args.opa, "OPA")
    from scuba_parity.opa_batch import as_of_ns
    now_ns = as_of_ns(spec.as_of)
    parts = []
    if provider == "m365":
        rego = sweep.scubagear_rego(_need(args.scubagear, "the ScubaGear checkout"))
        exports = [v.export for v in views]
        for package, filename in sweep.M365_PACKAGES.items():
            parts.append(coverage.rego_coverage(opa, package, [rego / f"{filename}.rego", rego / "Utils"], exports,
                                                now_ns=now_ns))
    else:
        from scuba_parity import goggles_driver as driver
        checkout = _need(args.scubagoggles, "the ScubaGoggles checkout")
        providers = driver.run_providers([v.sample for v in views], checkout=checkout,
                                         python=driver.venv_python(_need(args.goggles_venv, "the driver venv")))
        providers = [p for p in providers if "driver_error" not in p]
        rego = checkout / "scubagoggles" / "rego"
        for product in driver.PRODUCTS:
            parts.append(coverage.rego_coverage(opa, product, [rego / f"{product.capitalize()}.rego", rego / "Utils.rego"],
                                                providers, now_ns=now_ns))
    return {**coverage.merge_rego(parts), "tenants": len(views)}


def report_command(args: argparse.Namespace) -> int:
    runs = sorted(args.out.glob("run-*.json"))
    if not runs:
        raise SweepError("no run found under the sweep directory")
    entries = load_divergences()
    kinds = {}
    from scuba_parity.compare import divergence_kinds
    kinds = divergence_kinds(entries)
    unreachable = []
    if args.unreachable:
        try:
            unreachable = coverage.load_unreachable(json.loads(args.unreachable.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            raise SweepError("the unreachable list cannot be read") from None
    aggregates, specs, all_clusters, cells_cov, rego_cov, cell_hits = {}, {}, [], {}, {}, {}
    headers = {path.stem.removeprefix("run-"): _run_header(path) for path in runs}
    recorded_pins = _recorded_pins(headers)
    incomplete = set()
    prepared = {}  # every provider is read and checked before the first file is written
    for provider, header in headers.items():
        directory = args.out / provider
        parts = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("shard-*/aggregate.json"))]
        if not parts:
            raise SweepError(f"no shard of {provider} found")
        unfinished = sweep.unfinished_shards(directory)
        if unfinished:
            print(f"scuba-parity-sweep: {provider}: files are missing from {', '.join(unfinished)}", file=sys.stderr)
        if unfinished or not shards_complete(directory):
            incomplete.add(provider)
            print(f"scuba-parity-sweep: {provider}: the shards are not one complete set; not publishable", file=sys.stderr)
        aggregates[provider] = summary.merge_aggregates(parts)
        found = clustering.cluster(_rows(directory))
        wanted = [c for c in found if not clustering.wholly_documented(c)
                  and c["signature"]["lane"] != "not_expressible"][:args.minimise]
        spec = pools = backends = None
        if wanted or args.rego_coverage:  # only these two regenerate tenants
            spec, pools = parse_parity_spec(header["spec"]), _run_pools(header)
            backends = make_backends(provider, spec, args)
        prepared[provider] = found, wanted, spec, pools, backends
    for provider, header in headers.items():
        found, wanted, spec, pools, backends = prepared[provider]
        specs[provider] = {"seed": header["spec"]["seed"], "count": header["spec"]["count"],
                           "as_of": header["spec"]["as_of"], **_recorded_ids(header),
                           "builders": header["builders"],
                           "sha256": hashlib.sha256(json.dumps(header["spec"], sort_keys=True).encode()).hexdigest()[:16]}
        if wanted:
            (args.out / "reproducers").mkdir(exist_ok=True)
            for item in wanted:
                result = sweep.minimise_cluster(item, spec, backends, pools=pools, tests=args.minimise_tests,
                                                entries=entries)
                _json_write(args.out / "reproducers" / f"{provider}-{item['id']}.json", result)
                item["reproducer"] = f"reproducers/{provider}-{item['id']}.json"
        for item in found:
            item["documented_kinds"] = sorted({kinds.get(d, "intended") for d in item["documented"]})
        all_clusters.extend({**item, "provider": provider} for item in found)
        cells_cov[provider] = coverage.cell_coverage(aggregates[provider]["cells"], coverage.catalogue_cells(provider),
                                                     coverage.cells_of_provider(unreachable, provider))
        cell_hits[provider] = coverage.cell_hits(aggregates[provider]["cells"])
        if args.rego_coverage:
            rego_cov[provider] = rego_lines(provider, spec, args, backends, pools)
        sections = _sections_of(provider)
        boosts = coverage.pass2_boosts(cells_cov[provider], sections)
        if boosts:
            _json_write(args.out / f"pass2-spec-{provider}.json", {**header["spec"], "boosts": boosts})
    harness = sum(1 for c in all_clusters if c["signature"]["lane"] == "harness")
    brief = {"cells": {p: summary.coverage_brief(c) for p, c in cells_cov.items()},
             "rego": {p: {k: v for k, v in c.items() if k != "files"} for p, c in rego_cov.items()}}
    document = summary.summarise(aggregates, pins=recorded_pins, specs=specs, coverage=brief, harness_clusters=harness,
                                 incomplete=incomplete)
    _json_write(args.out / "clusters.json", all_clusters)
    _json_write(args.out / "coverage.json", {"cells": cells_cov, "rego": rego_cov})
    _json_write(args.out / "cell-hits.json", cell_hits)
    _json_write(args.out / "summary.json", document)
    (args.out / "summary.md").write_text(summary.render_markdown(document), encoding="utf-8")
    opened = sum(block["headline"]["open"] + block["harness_failures"] + block["lane_b"]["differences"]
                 for block in document["providers"].values())
    publishable = all(b["publishable"] for b in document["providers"].values())
    print(json.dumps({"providers": sorted(aggregates), "clusters": len(all_clusters), "open": opened,
                      "publishable": publishable}, sort_keys=True))
    return 1 if args.strict and (opened or not publishable) else 0


def coverage_command(args: argparse.Namespace) -> int:
    """Cell coverage of several runs together: hits add up per (policy, cell) across the given cell-hits.json files."""
    unreachable = []
    if args.unreachable:
        try:
            unreachable = coverage.load_unreachable(json.loads(args.unreachable.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            raise SweepError("the unreachable list cannot be read") from None
    totals: dict[str, dict[str, int]] = {}
    for path in args.hits:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise SweepError(f"cannot read {path.name}") from None
        for provider, hits in document.items():
            held = totals.setdefault(provider, {})
            for key, count in hits.items():
                held[key] = held.get(key, 0) + int(count)
    result = {}
    for provider, hits in sorted(totals.items()):
        nested: dict[str, dict[str, Any]] = {}
        for key, count in hits.items():
            policy, cell = key.split("|", 1)
            nested.setdefault(policy, {})[cell] = {"-": {"hits": count}}
        result[provider] = coverage.cell_coverage(nested, coverage.catalogue_cells(provider),
                                                  coverage.cells_of_provider(unreachable, provider))
    _json_write(args.write, {"runs": [path.name for path in args.hits], "cells": result})
    print(json.dumps({p: summary.coverage_brief(c) for p, c in result.items()}, sort_keys=True))
    return 0


def _sections_of(provider: str) -> dict[str, list[str]]:
    if provider == "m365":
        from azure_tenant_audit.value_rules import catalogue
        policies = catalogue.catalogue()["policies"]
    else:
        from azure_tenant_audit.value_rules.gws import catalogue as gws_catalogue
        policies = gws_catalogue.catalogue()["policies"]
    return {policy: list(row["sections"]) for policy, row in policies.items()}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        commands = {"run": run_command, "report": report_command, "coverage": coverage_command}
        return commands[args.command](args)
    except (SweepError, ValueError) as exc:
        print(f"scuba-parity-sweep: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
