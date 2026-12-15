#!/usr/bin/env python3
"""Run the breach sweep on label-preserving variants of generated fixtures.

    python3 scripts/breach-adversarial.py build --spec scripts/synth_tenants/specs/breach-full.json --seed 7001 --out outputs/round-1

The spec retains its generator seeds. The round seed selects mutations and
their random draws. --base and --operator rerun one recorded attempt. Supply
--operators with a JSON array of data operators to replace the built-in registry.
Each object has id, provider, kind, signal (or null), realism and operations,
with optional kinds selecting plant subtypes or trap names.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from collections import Counter
from contextlib import nullcontext
from importlib import import_module
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from synth_tenants import mutations_gws, mutations_m365  # noqa: E402
from synth_tenants.core import dumps, write_corpus  # noqa: E402
from synth_tenants.mutate import (  # noqa: E402
    Attempt,
    Mutation,
    MutationError,
    Row,
    data_mutation,
    mutate_corpus,
)

from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402

PROOF = import_module("breach-proof")
DEFAULT_CAP = 4
PLANT_OUTCOMES = ("found", "evaded_clear", "evaded_not_assessed", "severity_mismatch", "unexpected_status")
COUNTS = (
    "applied", "effective_variants", "no_effect", "label_broken", "targeted_plants", *PLANT_OUTCOMES,
    "replay_crashes", "benign_applied", "false_alarms", "benign_non_clear",
)


def build_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(prog="breach-adversarial", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", allow_abbrev=False)
    build.add_argument("--spec", type=Path, required=True)
    build.add_argument("--seed", type=int, required=True, help="Round seed for mutations.")
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--max-per-tenant", type=int, default=DEFAULT_CAP, help=f"Maximum applied variants per tenant (default {DEFAULT_CAP}).")
    build.add_argument("--operators", type=Path, help="JSON array of declarative operators.")
    build.add_argument("--base", help="Optional reproduction target, e.g. s0-m365/t00003.")
    build.add_argument("--operator", help="Optional operator ID for an exact reproduction.")
    build.add_argument("--keep-corpus", action="store_true", help="Keep generated and mutated corpora under --out/corpora.")
    return parser


def _operators(path: Path | None) -> tuple[Mutation, ...]:
    if path is None:
        return mutations_m365.OPERATORS + mutations_gws.OPERATORS
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise MutationError("operator proposal file must contain a non-empty array")
    operators = []
    required = {"id", "provider", "kind", "signal", "realism", "operations"}
    for item in raw:
        if not isinstance(item, dict) or not required <= item.keys() or item.keys() - required - {"kinds"}:
            raise MutationError("invalid fields in operator proposal")
        kinds = item.get("kinds", [])
        if not isinstance(kinds, list) or not all(isinstance(kind, str) and kind for kind in kinds):
            raise MutationError("operator kinds must be an array of non-empty strings")
        operations = item["operations"]
        if not isinstance(operations, list):
            raise MutationError("operations must be an array")
        operators.append(data_mutation(item["id"], item["provider"], item["kind"], item["signal"], item["realism"], operations, kinds=tuple(kinds)))
    return tuple(operators)


def _counts() -> Counter:
    return Counter(dict.fromkeys(COUNTS, 0))


def _plant_outcome(plant: Row) -> tuple[str, str]:
    if plant["found"]:
        return "found", "found"
    status = next((item.removeprefix("block_reads_") for item in plant["miss"] if item.startswith("block_reads_")), "found")
    if status in PROOF.GAP_STATUSES:
        return "evaded_not_assessed", status
    if status == "clear" or (status == "found" and "no_finding_cites_the_planted_object" in plant["miss"]):
        return "evaded_clear", status
    if status == "found":
        return "severity_mismatch", status
    return "unexpected_status", status


def _snapshot(row: Row, run: Path | None) -> dict[str, str] | None:
    if row["rc"] not in (0, 1) or not row["valid"] or run is None:
        return None
    try:
        return {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (run / "normalized").glob("*.json")
        } or None
    except OSError:
        return None


class Round:
    def __init__(self, seed: int, operators: tuple[Mutation, ...]):
        self.seed = seed
        self.operators = {operator.id: operator for operator in operators}
        self.signal_rules = PROOF.catalogue_rules()
        self.by_provider = {provider: _counts() for provider in PROOF.PROVIDERS}
        self.by_operator = {ident: _counts() for ident in self.operators}
        self.by_signal = {signal: _counts() for signal in self.signal_rules}
        self.base_snapshots: dict[str, dict[str, str]] = {}
        self.attempts: dict[str, tuple[Attempt, Row]] = {}
        self.co_plants = {provider: Counter(dict.fromkeys(("labels", *PLANT_OUTCOMES), 0))
                          for provider in PROOF.PROVIDERS}
        self.co_plant_differences: list[Row] = []
        self.evasions: list[Row] = []
        self.false_alarms: list[Row] = []
        self.benign_non_clear: list[Row] = []
        self.replay_crashes: list[Row] = []
        self.proof_differences: list[Row] = []
        self.broken: list[Row] = []
        self.no_effect: list[Row] = []

    def observe_base(self, row: Row, statuses: dict[str, Row], run: Path | None) -> None:
        if (snapshot := _snapshot(row, run)) is not None:
            self.base_snapshots[row["tenant"]] = snapshot

    def add(self, corpus: str, attempt: Attempt) -> None:
        context = {"seed": self.seed, "base": f"{corpus}/{attempt.base}", "operator": attempt.operator, "provider": attempt.provider}
        self.attempts[f"{corpus}/{attempt.tenant}"] = attempt, context
        totals = self._totals(attempt)
        for counter in totals:
            counter["applied"] += 1
            counter["label_broken"] += attempt.label_broken
            counter["benign_applied"] += int(attempt.kind == "benign" and not attempt.label_broken)
        if attempt.label_broken:
            self.broken.append({**context, "signals": list(attempt.signals)})
            signals = (self.by_signal if attempt.kind == "benign" else attempt.signals)
            for signal in signals:
                if signal.startswith(attempt.provider + "."):
                    self.by_signal[signal]["applied"] += 1
                    self.by_signal[signal]["label_broken"] += 1

    def _totals(self, attempt: Attempt) -> tuple[Counter, Counter]:
        return self.by_provider[attempt.provider], self.by_operator[attempt.operator]

    def observe(self, row: Row, statuses: dict[str, Row], run: Path | None) -> None:
        attempt, context = self.attempts[row["tenant"]]
        totals = self._totals(attempt)
        signals = attempt.signals
        if attempt.kind == "benign":
            signals = tuple(sig for sig in self.by_signal if sig.startswith(attempt.provider + "."))
        for signal in signals:
            self.by_signal[signal]["applied"] += 1
            self.by_signal[signal]["benign_applied"] += int(attempt.kind == "benign")
        affected = (*totals, *(self.by_signal[signal] for signal in signals))
        snapshot = _snapshot(row, run)
        base = self.base_snapshots.get(context["base"])
        if snapshot is None or base is None:
            for counter in affected:
                counter["replay_crashes"] += 1
            reason = "variant_snapshot_unavailable" if snapshot is None else "base_snapshot_unavailable"
            self.replay_crashes.append({**context, "rc": row["rc"], "valid": row["valid"], "reason": reason})
            return
        effective = snapshot != base
        for counter in affected:
            counter["effective_variants" if effective else "no_effect"] += 1
        if not effective:
            self.no_effect.append(context)
        if attempt.kind == "evasion":
            if effective:
                self._observe_plants(attempt, context, row["plants"], statuses, totals)
            return
        for alarm in row["false_alarms"]:
            hit_signals = set(alarm["signals"])
            hit_signals.update(signal for signal, rules in self.signal_rules.items() if set(rules).intersection(alarm["rule_ids"]))
            for signal in sorted(hit_signals):
                for counter in (*totals, self.by_signal[signal]):
                    counter["false_alarms"] += 1
                self.false_alarms.append({**context, "signal": signal, "rule_ids": alarm["rule_ids"]})
        reads = [*row["non_clear"], *(
            {"signal": signal, "status": "absent", "reason": "signal_absent"}
            for signal in signals if signal not in statuses
        )]
        for read in reads:
            for counter in (*totals, self.by_signal[read["signal"]]):
                counter["benign_non_clear"] += 1
            self.benign_non_clear.append({**context, **read})

    def _observe_plants(self, attempt: Attempt, context: Row, plants: list[Row],
                        statuses: dict[str, Row], totals: tuple[Counter, Counter]) -> None:
        operator = self.operators[attempt.operator]
        for plant in plants:
            signal = plant["signal"]
            result, status = _plant_outcome(plant)
            detail = {**context, "signal": signal, "plant": plant["kind"], "outcome": result,
                      "status": status, "reason": statuses.get(signal, {}).get("reason"), "miss": plant["miss"]}
            targeted = signal == operator.signal and (not operator.kinds or plant["kind"] in operator.kinds)
            if targeted:
                for counter in (*totals, self.by_signal[signal]):
                    counter["targeted_plants"] += 1
                    counter[result] += 1
                if result != "found":
                    observations = self.evasions if result.startswith("evaded_") else self.proof_differences
                    observations.append(detail)
            else:
                co_plants = self.co_plants[attempt.provider]
                co_plants["labels"] += 1
                co_plants[result] += 1
                if result != "found":
                    self.co_plant_differences.append(detail)

    def report(self, base: Row, mutated: Row) -> Row:
        return {
            "schema_version": "2", "seed": self.seed,
            "base": base, "variants_replayed": mutated["totals"]["tenants"],
            "by_provider": self.by_provider, "by_signal": self.by_signal, "by_operator": self.by_operator,
            "operators": {
                name: {"kind": op.kind, "provider": op.provider, "signal": op.signal, "realism": op.realism}
                for name, op in self.operators.items()
            },
            "evasions": self.evasions, "false_alarms": self.false_alarms, "label_broken": self.broken,
            "no_effect": self.no_effect, "benign_non_clear": self.benign_non_clear,
            "co_plants": self.co_plants, "co_plant_differences": self.co_plant_differences,
            "replay_crashes": self.replay_crashes, "proof_differences": self.proof_differences,
        }


def render_markdown(report: Row) -> str:
    base = report["base"]["totals"]
    lines = [
        "# Breach sweep adversarial round", "",
        f"Mutation seed {report['seed']}. Base proof found {base['found']}/{base['planted']} plants in "
        f"{base['tenants']} tenants, with {base['false_alarms']} false alarms and {base['replay_failures']} replay failures.", "",
        "Applied counts are per sample. Plant outcomes count targeted plant labels replayed in effective variants. "
        "No-effect variants have byte-identical normalised JSON. "
        "Benign non-clear reads exclude catalogue-expected partial reads and include labelled trap findings. "
        "Label failures were discarded before replay.",
    ]
    for title, key in (("Providers", "by_provider"), ("Signals", "by_signal"), ("Operators", "by_operator")):
        lines.extend(("", f"## {title}", "", "| Name | " + " | ".join(COUNTS) + " |",
                      "|---|" + "---:|" * len(COUNTS)))
        for name, counts in sorted(report[key].items()):
            lines.append(f"| {name} | " + " | ".join(str(counts[column]) for column in COUNTS) + " |")
    lines.extend(("", "## Co-plant outcomes in effective variants", ""))
    for provider, counts in sorted(report["co_plants"].items()):
        lines.append(f"- {provider}: " + ", ".join(f"{count} {name}" for name, count in counts.items()))
    for title, key in (("Evasions", "evasions"), ("False alarms", "false_alarms"),
                       ("Benign non-clear reads", "benign_non_clear"), ("Replay crashes", "replay_crashes"),
                       ("Other proof differences", "proof_differences"), ("Co-plant differences", "co_plant_differences"),
                       ("Discarded variants", "label_broken")):
        lines.extend(("", f"## {title}", ""))
        for item in report[key]:
            context = f"Seed {item['seed']}, `{item['base']}`, `{item['operator']}`"
            detail = ", ".join(f"{name}={item[name]}"
                               for name in ("signal", "plant", "outcome", "status", "reason", "rule_ids", "rc") if name in item)
            lines.append(f"- {context}" + (f" ({detail})" if detail else ""))
        if not report[key]:
            lines.append("None.")
    return "\n".join(lines) + "\n"


def _one_base(base: list[Path], target: str, work: Path) -> list[Path]:
    corpus_name, _, tenant_name = target.partition("/")
    for corpus in base:
        if corpus.name == corpus_name:
            for tenant in PROOF.tenant_dirs(corpus):
                if tenant.name == tenant_name:
                    into = work / "reproduce" / corpus.name
                    files = {name: PROOF._read(tenant / name) for name in ("sample.json", "labels.json", "meta.json")}
                    write_corpus(into, [(tenant.name, files)])
                    return [into]
    raise MutationError("base reproduction target did not match a corpus tenant")


def run(args: argparse.Namespace) -> Row:
    operators = _operators(args.operators)
    ids = {item.id for item in operators}
    if len(ids) != len(operators) or any(item.signal and item.signal not in PROOF.catalogue_rules() for item in operators):
        raise MutationError("operator IDs must be unique and signals must be assessed")
    if args.operator is not None:
        operators = tuple(op for op in operators if op.id == args.operator)
        if not operators:
            raise MutationError("unknown operator")
    if args.max_per_tenant < 1:
        raise MutationError("--max-per-tenant must be positive")
    if args.base and not args.operator:
        raise MutationError("--base requires --operator")
    round_ = Round(args.seed, operators)
    if args.keep_corpus:
        keep = args.out / "corpora"
        keep.mkdir(parents=True)
        workspace = nullcontext(keep)
    else:
        workspace = tempfile.TemporaryDirectory(prefix="breach-adversarial-")
    with workspace as scratch:
        # Keep explicit output paths intact and use the physical private temporary directory.
        work = Path(scratch) if args.keep_corpus else Path(scratch).resolve(strict=True)
        base = PROOF.generate_corpora(args.spec, work / "base")
        if args.base:
            base = _one_base(base, args.base, work)
        variants = []
        for corpus in base:
            out = work / "mutated" / corpus.name
            for attempt in mutate_corpus(corpus, out, args.seed, operators, args.max_per_tenant):
                round_.add(corpus.name, attempt)
            if any(out.glob("*/labels.json")):
                variants.append(out)
        if not round_.attempts:
            raise MutationError("no operators applied to the selected base corpus")
        print(f"Replaying base corpus and {sum(not attempt.label_broken for attempt, _ in round_.attempts.values())} mutations.", flush=True)
        base_proof = PROOF.prove(base, work, None, observe=round_.observe_base)
        print(f"Base proof completed in {base_proof['timing']['seconds']} s.", flush=True)
        mutated = PROOF.prove(variants, work, None, observe=round_.observe)
        return {
            **round_.report(base_proof, mutated),
            "max_per_tenant": args.max_per_tenant,
            "mutation_manifests": {
                corpus.name: hashlib.sha256((work / "mutated" / corpus.name / "SHA256SUMS").read_bytes()).hexdigest()
                for corpus in base
            },
        }


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run(args)
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "adversarial.json").write_text(dumps(report), encoding="ascii")
        (args.out / "adversarial.md").write_text(render_markdown(report), encoding="utf-8")
        (args.out / "evasions.jsonl").write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in report["evasions"]), encoding="utf-8",
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"breach-adversarial: {exc}", file=sys.stderr)
        return 2
    for provider, totals in report["by_provider"].items():
        print(f"{provider}: {totals['effective_variants']} effective variants, {totals['no_effect']} no effect, "
              f"found {totals['found']}/{totals['targeted_plants']} targeted plant labels replayed in effective variants, "
              f"clear evasions {totals['evaded_clear']}, "
              f"unassessed evasions {totals['evaded_not_assessed']}, label breaks {totals['label_broken']}, "
              f"benign false alarms {totals['false_alarms']}, benign non-clear reads {totals['benign_non_clear']}")
    return 0 if any(totals["effective_variants"] for totals in report["by_provider"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
