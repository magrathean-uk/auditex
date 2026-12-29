#!/usr/bin/env python3
"""Breach sweep proof harness: replay a synthetic tenant corpus offline and score it against the generator's labels.

    python3 scripts/breach-proof.py --spec scripts/synth_tenants/specs/breach-small.json --out outputs/breach-proof
    python3 scripts/breach-proof.py --corpus corpus-dir --out outputs/breach-proof

Local files only, no network. Each tenant is replayed in-process through the offline pipeline (``--offline --sample``;
``auditex google run --offline`` for Google Workspace). The score reads only ``labels.json`` and the run's findings and
``breach_sweep`` report block, so it does not depend on how the product decides a status:

* plants: found when a finding of the plant's rules (breach rules, or the mapped hygiene rules the label names) cites a
  planted object, matches any labelled severity and the block reads ``found``;
* traps and clean tenants: a breach finding or an assessed signal that reads ``found`` is a false alarm unless a trap
  specifies that exact rule, object and severity. An expected trap finding must also be present. Mapped hygiene rules
  may fire on traps and are counted only when they make the signal read ``found``;
* gaps: the labelled signal must exist in the block and read the labelled status and reason (a labelled reason matches
  the block's reason exactly or as a prefix before ``:``). A missing signal row, ``clear``, ``found`` or any other
  status, or a different reason is a gap mismatch and fails the proof; ``clear`` also counts as wrongly clear. A label
  without status or reason still needs the row and accepts ``partial`` or ``not_assessed``;
* clean tenants: every assessed signal must have its row and read ``clear``, except for a part the catalogue says no
  rule checks;
* framework tables: a rule that a signal's limits name as not judged must not read ``pass`` in any framework table of
  the same report pack.

``--spec`` takes a generator spec or a wrapper ``{"specs": [<spec>, ...]}`` (one spec per provider). Writes
``breach-proof.json`` and ``breach-proof.md`` to ``--out``. Exit 0 when every plant is found with no false alarm, no
wrongly clear gap, no gap mismatch, no clean tenant that does not read clear, no unjudged rule that passes a framework
table and no replay failure; 1 when not; 2 for a usage or spec error.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import logging
import shutil
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "src"))

from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.core import write_corpus  # noqa: E402
from synth_tenants.spec import SpecError, parse_spec  # noqa: E402

from azure_tenant_audit.argument_parser import build_argument_parser  # noqa: E402

SCHEMA_VERSION = "1"
PROVIDERS = {"m365": m365, "gws": gws}
MAX_LISTED = 50  # problem rows kept in the report; the counts are always complete


class ProofError(ValueError):
    """The corpus or spec cannot be used; the message says why."""


def build_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(prog="breach-proof", description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--spec", type=Path, help="Generator spec (JSON), or a wrapper with a 'specs' list.")
    source.add_argument("--corpus", type=Path, action="append", help="A corpus built by synth-tenants.py (repeatable).")
    parser.add_argument("--out", required=True, type=Path, help="Directory for breach-proof.json and breach-proof.md.")
    parser.add_argument("--work", type=Path, help="Scratch directory for a generated corpus and replay runs (absent or empty; default: a temp dir).")
    parser.add_argument("--keep-corpus", action="store_true", help="Keep a generated corpus under --work instead of deleting it.")
    parser.add_argument("--limit", type=int, help="Replay only the first N tenants of each corpus (smoke runs).")
    return parser


# ---------------------------------------------------------------------------------------------------------------- corpus


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _spec_documents(path: Path) -> list[Any]:
    try:
        raw = _read(path)
    except (OSError, ValueError) as exc:
        raise ProofError(f"cannot read spec: {exc}") from exc
    if isinstance(raw, dict) and "specs" in raw and "seed" not in raw:
        specs = raw["specs"]
        if not isinstance(specs, list) or not specs:
            raise ProofError("'specs' must be a non-empty list")
        return specs
    return [raw]


def generate_corpora(spec_path: Path, into: Path) -> list[Path]:
    """Build each spec's corpus under ``into``; one directory per spec, named by position and provider."""
    corpora = []
    for number, raw in enumerate(_spec_documents(spec_path)):
        module = gws if isinstance(raw, dict) and raw.get("provider") == "gws" else m365
        try:
            spec = parse_spec(raw, module.signal_ids(), module.trap_names())
            tenants = module.generate(spec)
        except (SpecError, ValueError) as exc:
            raise ProofError(f"spec {number}: {exc}") from exc
        corpus = into / f"s{number}-{spec.provider}"
        corpus.mkdir(parents=True)
        write_corpus(corpus, tenants)
        corpora.append(corpus)
    return corpora


def tenant_dirs(corpus: Path) -> list[Path]:
    found = sorted(path.parent for path in corpus.glob("*/labels.json") if (path.parent / "sample.json").is_file())
    if not found:
        raise ProofError(f"{corpus.name}: no tenants (expected <tenant>/sample.json and labels.json)")
    return found


# ---------------------------------------------------------------------------------------------------------------- replay


def replay(tenant: Path, meta: dict[str, Any], runs: Path) -> tuple[Path, int]:
    """Replay one sample offline in-process; returns the run directory and the exit code."""
    base = ["--offline", "--as-of", meta["as_of"], "--sample", str(tenant / "sample.json"), "--tenant-name", "synth",
            "--run-name", "r", "--out", str(runs)]
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        if meta["provider"] == "gws":
            from auditex import cli as product_cli

            code = product_cli.main(["google", "run", *base, "--domain", meta["domain"]])
        else:
            from azure_tenant_audit import cli as engine_cli

            code = engine_cli.main(base)
    return runs / "synth-r", int(code or 0)


def load_run(run: Path) -> dict[str, Any]:
    """What the score needs from a run: bundle validity, every finding, the breach block's signal rows and the
    frameworks each rule passes."""
    findings_path = run / "findings" / "findings.json"
    pack_path = run / "reports" / "report-pack.json"
    validation_path = run / "validation.json"
    pack = _read(pack_path) if pack_path.is_file() else {}
    passes: dict[str, list[str]] = {}
    for framework, table in ((pack.get("baseline_alignment") or {}).get("frameworks") or {}).items():
        for rule in (rule for control in table.get("controls") or [] for rule in control.get("rule_statuses") or []):
            if rule.get("status") == "pass" and framework not in passes.setdefault(rule["rule_id"], []):
                passes[rule["rule_id"]].append(framework)
    return {
        "valid": bool(_read(validation_path).get("valid")) if validation_path.is_file() else False,
        "findings": _read(findings_path) if findings_path.is_file() else [],
        "block": pack.get("breach_sweep") or {},
        "passes": passes,
    }


# ------------------------------------------------------------------------------------------------------------------ score


def _signal_statuses(block: dict[str, Any], provider: str) -> dict[str, dict[str, Any]]:
    rows = block.get("signals") or []
    assessed = _assessed_signals()
    return {
        row["id"]: row for row in rows
        if (signal := assessed.get(row.get("id"))) is not None
        and row.get("provider") == provider == signal["provider"] and row.get("wave") == signal["wave"]
    }


def _cites(finding: dict[str, Any], object_ids: list[str]) -> bool:
    text = json.dumps(finding, sort_keys=True)
    return any(object_id in text for object_id in object_ids)


GAP_STATUSES = ("partial", "not_assessed")


def gap_misses(gap: dict[str, Any], item: dict[str, Any] | None) -> list[str]:
    """Why a gap read does not satisfy its label; empty when it does. The named assessed signal row must exist: a missing
    row is never a pass. With a labelled status the row must read it, otherwise any gap status (never clear, found or
    unknown text). A labelled reason must equal the row's reason or be its prefix up to a ``:``."""
    if item is None:
        return ["signal_missing"]
    status, expected = item.get("status"), gap.get("status")
    miss = []
    if expected:
        if status != expected:
            miss.append(f"status_{status}_expected_{expected}")
    elif status not in GAP_STATUSES:
        miss.append(f"status_{status}_expected_not_clear")
    reason = gap.get("reason")
    if reason and not miss:
        actual = item.get("reason")
        if not actual:
            miss.append(f"reason_missing_expected_{reason}")
        elif actual != reason and not str(actual).startswith(f"{reason}:"):
            miss.append(f"reason_{actual}_expected_{reason}")
    return miss


def score_tenant(name: str, meta: dict[str, Any], labels: dict[str, Any], run: dict[str, Any] | None, rc: int | None,
                 catalogue: dict[str, list[str]], unchecked: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """One tenant's row. ``run`` is None when the replay crashed. ``unchecked`` is each signal's catalogue
    ``not_assessed_reasons`` (parts no rule checks): a clean tenant reading partial for one of them is expected. A
    signal of ``catalogue`` with no row on a clean or trap tenant reads ``absent``."""
    variant = str(meta.get("variant", ""))
    kind = variant.partition(":")[0]
    row: dict[str, Any] = {
        "tenant": name, "provider": meta["provider"], "seed": meta.get("seed"), "index": meta.get("index"),
        "variant": variant, "kind": kind, "rc": rc, "valid": bool(run and run["valid"]),
        "plants": [], "false_alarms": [], "gaps": [], "non_clear": [], "trap_mismatches": [],
        "framework_passes": [],
    }
    if run is None:
        return row
    breach_ids = set(labels.get("breach_rule_ids", []))
    breach_findings = [f for f in run["findings"] if f.get("rule_id") in breach_ids]
    statuses = _signal_statuses(run["block"], meta["provider"])
    severity_traps = [trap for trap in labels.get("traps", []) if trap.get("expected_severity")] if kind == "trap" else []
    allowed_findings = []
    allowed_signals = set()
    for plant in [*labels.get("plants", []), *severity_traps]:
        signal = plant["signal"]
        severity = plant.get("expected_severity") or plant.get("severity")
        rules = set(plant.get("rule_ids", []))
        if not rules and not severity:
            rules.update(catalogue.get(signal, []))
        cited = [f for f in run["findings"] if f["rule_id"] in rules and _cites(f, plant["object_ids"])]
        matched = [f for f in cited if not severity or f.get("severity") == severity]
        status = statuses.get(signal, {}).get("status", "absent")
        miss = [] if cited else ["no_finding_cites_the_planted_object"]
        if cited and not matched:
            miss.append(f"no_cited_finding_at_expected_severity:{severity}")
        if status != "found":
            miss.append(f"block_reads_{status}")
        row["plants"].append({"signal": signal, "kind": plant.get("kind") or plant.get("trap"), "found": not miss, "miss": miss,
                              "rule_ids": sorted({f["rule_id"] for f in matched})})
        if "expected_severity" in plant and matched:
            allowed_findings.extend(matched)
            allowed_signals.add(signal)
    if kind in ("clean", "trap"):
        found_signals = sorted(sig for sig, item in statuses.items() if item.get("status") == "found" and sig not in allowed_signals)
        unexpected = [f for f in breach_findings if f not in allowed_findings]
        if unexpected or found_signals:
            row["false_alarms"].append({"rule_ids": sorted({f["rule_id"] for f in unexpected}), "signals": found_signals})
        expected = unchecked or {}
        row["non_clear"] = [{"signal": sig, "status": item.get("status"), "reason": item.get("reason")}
                            for sig, item in sorted(statuses.items()) if item.get("status") != "clear"
                            and not (item.get("status") == "partial" and item.get("reason") in expected.get(sig, []))]
        row["non_clear"] += [{"signal": sig, "status": "absent", "reason": "signal_absent"} for sig in sorted(catalogue)
                             if sig.startswith(f"{meta['provider']}.") and sig not in statuses]
    passes = run.get("passes") or {}
    for sig, item in sorted(statuses.items()):
        for rule_id in sorted({str(limit).partition(":")[0] for limit in item.get("limits") or []} & set(passes)):
            row["framework_passes"].append({"signal": sig, "rule_id": rule_id, "frameworks": passes[rule_id]})
    for trap in labels.get("traps", []):
        signal = trap["signal"]
        expected_status = trap.get("status")
        status = statuses.get(signal, {}).get("status", "absent")
        if expected_status and status != expected_status:
            row["trap_mismatches"].append({"signal": signal, "status": status, "expected": expected_status})
    for gap in labels.get("gaps", []):
        item = statuses.get(gap["signal"])
        miss = gap_misses(gap, item)
        row["gaps"].append({"signal": gap["signal"], "expected": gap.get("status"), "reason": gap.get("reason"),
                            "status": item.get("status") if item else "absent", "block_reason": (item or {}).get("reason"),
                            "wrongly_clear": bool(item) and item.get("status") == "clear", "matched": not miss, "miss": miss})
    return row


def summarise(rows: list[dict[str, Any]], signals: list[str]) -> dict[str, Any]:
    per_signal = {sig: {"planted": 0, "found": 0, "missed": 0} for sig in signals}
    traps: dict[str, dict[str, int]] = {}
    gaps: dict[str, Counter] = {}
    misses, false_alarms, wrongly_clear, replay_failures, clean_non_clear = [], [], [], [], []
    gap_mismatches: list[dict[str, Any]] = []
    trap_mismatches: list[dict[str, Any]] = []
    framework_passes: list[dict[str, Any]] = []
    counts = Counter()
    for row in rows:
        counts[row["kind"]] += 1
        where = {"tenant": row["tenant"], "seed": row["seed"], "index": row["index"], "variant": row["variant"]}
        if row["rc"] is None or row["rc"] not in (0, 1) or (row["kind"] != "gap" and not row["valid"]):
            replay_failures.append({**where, "rc": row["rc"], "valid": row["valid"]})
        for plant in row["plants"]:
            entry = per_signal.setdefault(plant["signal"], {"planted": 0, "found": 0, "missed": 0})
            entry["planted"] += 1
            entry["found" if plant["found"] else "missed"] += 1
            if not plant["found"]:
                misses.append({**where, "signal": plant["signal"], "miss": plant["miss"]})
        if row["kind"] == "trap":
            trap = traps.setdefault(row["variant"].partition(":")[2], {"tenants": 0, "false_alarms": 0})
            trap["tenants"] += 1
            trap["false_alarms"] += len(row["false_alarms"])
        for alarm in row["false_alarms"]:
            false_alarms.append({**where, **alarm})
        trap_mismatches.extend({**where, **mismatch} for mismatch in row["trap_mismatches"])
        framework_passes.extend({**where, **item} for item in row["framework_passes"])
        if row["kind"] == "clean" and row["non_clear"]:
            clean_non_clear.append({**where, "signals": row["non_clear"]})
        for gap in row["gaps"]:
            gaps.setdefault(gap["signal"], Counter())[gap["status"]] += 1
            if gap["wrongly_clear"]:
                wrongly_clear.append({**where, "signal": gap["signal"]})
            if not gap["matched"]:
                gap_mismatches.append({**where, "signal": gap["signal"], "miss": gap["miss"]})
    planted = sum(item["planted"] for item in per_signal.values())
    found = sum(item["found"] for item in per_signal.values())
    for item in per_signal.values():
        item["found_rate"] = round(item["found"] / item["planted"], 4) if item["planted"] else None
    gap_total = sum(sum(c.values()) for c in gaps.values())
    totals = {
        "tenants": len(rows), "by_kind": dict(sorted(counts.items())), "planted": planted, "found": found,
        "missed": planted - found, "found_rate": round(found / planted, 4) if planted else None,
        "false_alarms": len(false_alarms), "gap_reads": gap_total, "wrongly_clear": len(wrongly_clear),
        "gap_mismatches": len(gap_mismatches),
        "trap_mismatches": len(trap_mismatches), "framework_passes": len(framework_passes),
        "clean_tenants_not_clear": len(clean_non_clear), "replay_failures": len(replay_failures),
    }
    ok = bool(planted) and not totals["missed"] and not false_alarms and not wrongly_clear \
        and not gap_mismatches and not trap_mismatches and not framework_passes and not clean_non_clear \
        and not replay_failures
    return {
        "ok": ok, "totals": totals, "signals": dict(sorted(per_signal.items())),
        "traps": dict(sorted(traps.items())),
        "gaps": {sig: dict(sorted(counter.items())) for sig, counter in sorted(gaps.items())},
        "problems": {
            "misses": misses[:MAX_LISTED], "false_alarms": false_alarms[:MAX_LISTED],
            "wrongly_clear": wrongly_clear[:MAX_LISTED], "gap_mismatches": gap_mismatches[:MAX_LISTED],
            "trap_mismatches": trap_mismatches[:MAX_LISTED], "framework_passes": framework_passes[:MAX_LISTED],
            "replay_failures": replay_failures[:MAX_LISTED],
            "clean_non_clear": clean_non_clear[:MAX_LISTED],
        },
    }


# ---------------------------------------------------------------------------------------------------------------- report


def render_markdown(report: dict[str, Any]) -> str:
    totals, timing = report["totals"], report["timing"]
    pct = lambda value: "n/a" if value is None else f"{value * 100:.1f}%"  # noqa: E731
    lines = [
        "# Breach sweep proof", "",
        f"Result: **{'PASS' if report['ok'] else 'FAIL'}**. {totals['tenants']} tenants "
        + ", ".join(f"{count} {kind}" for kind, count in totals["by_kind"].items()) + ".", "",
        f"- Planted signals found: {totals['found']} of {totals['planted']} ({pct(totals['found_rate'])})",
        f"- False alarms on clean and trap tenants: {totals['false_alarms']}",
        f"- Trap reads that miss the labelled status: {totals['trap_mismatches']}",
        f"- Gap variants wrongly read clear: {totals['wrongly_clear']} of {totals['gap_reads']}",
        f"- Gap reads that miss the labelled signal row, status or reason: {totals['gap_mismatches']} of {totals['gap_reads']}",
        f"- Rules not judged that pass a framework table: {totals['framework_passes']}",
        f"- Clean tenants with a signal not clear: {totals['clean_tenants_not_clear']}",
        f"- Replay failures: {totals['replay_failures']}",
        f"- Time: {timing['seconds']} s for {totals['tenants']} tenants ({timing['seconds_per_tenant']} s each)", "",
        "## Signals", "", "| Signal | Planted | Found | Missed | Rate |", "|---|---|---|---|---|",
    ]
    lines += [f"| {sig} | {v['planted']} | {v['found']} | {v['missed']} | {pct(v['found_rate'])} |" for sig, v in report["signals"].items()]
    lines += ["", "## Traps", "", "| Trap | Tenants | False alarms |", "|---|---|---|"]
    lines += [f"| {name} | {v['tenants']} | {v['false_alarms']} |" for name, v in report["traps"].items()]
    lines += ["", "## Gaps", "", "| Signal | Reads |", "|---|---|"]
    lines += [f"| {sig} | " + ", ".join(f"{count} {status}" for status, count in reads.items()) + " |" for sig, reads in report["gaps"].items()]
    for title, key in (("Misses", "misses"), ("False alarms", "false_alarms"), ("Wrongly clear", "wrongly_clear"),
                       ("Gap mismatches", "gap_mismatches"), ("Trap mismatches", "trap_mismatches"),
                       ("Unjudged rules that pass a framework table", "framework_passes"),
                       ("Replay failures", "replay_failures"), ("Clean tenants not clear", "clean_non_clear")):
        rows = report["problems"][key]
        if rows:
            lines += ["", f"## {title}", ""]
            lines += [f"- seed {row['seed']} index {row['index']} ({row['variant']}): "
                      + json.dumps({k: v for k, v in row.items() if k not in ("tenant", "seed", "index", "variant")}, sort_keys=True)
                      for row in rows]
    return "\n".join(lines) + "\n"


# -------------------------------------------------------------------------------------------------------------------- run


@cache
def _assessed_signals() -> dict[str, dict[str, Any]]:
    data = _read(ROOT / "configs" / "breach-signals.json")
    return {
        item["id"]: item for item in data["signals"]
        if item.get("rule_ids") or (item.get("wave") == 1 and item.get("supporting_rule_ids"))
    }


def catalogue_rules() -> dict[str, list[str]]:
    return {signal: list(item.get("rule_ids", [])) for signal, item in _assessed_signals().items()}


def catalogue_unchecked() -> dict[str, list[str]]:
    return {
        signal: list((item.get("parameters") or {}).get("not_assessed_reasons", []))
        for signal, item in _assessed_signals().items()
    }


def prove(
    corpora: list[Path], work: Path, limit: int | None, *,
    observe: Callable[[dict[str, Any], dict[str, dict[str, Any]], Path | None], None] | None = None,
) -> dict[str, Any]:
    """Score a corpus and optionally expose each row and bundle before cleanup."""
    catalogue, unchecked = catalogue_rules(), catalogue_unchecked()
    rows: list[dict[str, Any]] = []
    started = time.monotonic()
    logging.disable(logging.CRITICAL)
    try:
        for corpus in corpora:
            for tenant in tenant_dirs(corpus)[:limit]:
                meta, labels = _read(tenant / "meta.json"), _read(tenant / "labels.json")
                runs = work / "runs"
                run_dir = None
                run: dict[str, Any] | None
                try:
                    try:
                        run_dir, rc = replay(tenant, meta, runs)
                        run = load_run(run_dir)
                    except Exception:  # noqa: BLE001 - one broken tenant must not stop the proof
                        run, rc, run_dir = None, None, None
                    row = score_tenant(f"{corpus.name}/{tenant.name}", meta, labels, run, rc, catalogue, unchecked)
                    rows.append(row)
                    if observe is not None:
                        observe(row, _signal_statuses(run["block"], meta["provider"]) if run is not None else {}, run_dir)
                finally:
                    shutil.rmtree(runs, ignore_errors=True)
    finally:
        logging.disable(logging.NOTSET)
    seconds = round(time.monotonic() - started, 1)
    report = {"schema_version": SCHEMA_VERSION, **summarise(rows, sorted(catalogue))}
    report["timing"] = {"seconds": seconds, "seconds_per_tenant": round(seconds / len(rows), 2) if rows else None}
    return report


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.limit is not None and args.limit < 1:
        print("breach-proof: --limit must be 1 or more", file=sys.stderr)
        return 2
    # Refuse a directory in use before the cleanup below is armed: its corpus and runs belong to the caller.
    if args.work is not None and args.work.exists() and (not args.work.is_dir() or any(args.work.iterdir())):
        print("breach-proof: --work must be absent or empty", file=sys.stderr)
        return 2
    cleanup = args.work is None
    # macOS TMPDIR can be a symlink. Resolve only scratch space we created.
    work = Path(tempfile.mkdtemp(prefix="breach-proof-")).resolve(strict=True) if cleanup else args.work
    try:
        if not cleanup:
            work.mkdir(parents=True, exist_ok=True)
        corpora = args.corpus or generate_corpora(args.spec, work / "corpus")
        report = prove(corpora, work, args.limit)
    except ProofError as exc:
        print(f"breach-proof: {exc}", file=sys.stderr)
        return 2
    finally:
        keep = args.keep_corpus and not cleanup
        if cleanup:
            shutil.rmtree(work, ignore_errors=True)
        elif not keep:
            shutil.rmtree(work / "corpus", ignore_errors=True)
            shutil.rmtree(work / "runs", ignore_errors=True)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "breach-proof.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (args.out / "breach-proof.md").write_text(render_markdown(report), encoding="utf-8")
    totals = report["totals"]
    print(f"breach-proof: {'PASS' if report['ok'] else 'FAIL'} - found {totals['found']}/{totals['planted']}, "
          f"false alarms {totals['false_alarms']}, wrongly clear {totals['wrongly_clear']}, "
          f"gap mismatches {totals['gap_mismatches']}, trap mismatches {totals['trap_mismatches']}, "
          f"framework passes {totals['framework_passes']}, clean tenants not clear {totals['clean_tenants_not_clear']}, "
          f"replay failures {totals['replay_failures']}, {report['timing']['seconds']} s")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
