"""Coverage for the sweep (plan D6): which of our rule cells the judgements hit, and which Rego lines upstream ran.

Cells: a cell is ``verdict/reason_code``, as the aggregates key it. The catalogue lists every cell of every policy row
(M365 ``value_rules.catalogue``, GWS ``value_rules.gws.catalogue``); a catalogue cell no judgement hit is unhit, one hit
fewer than ``TARGET_HITS`` times is thin, and a cell hit that the catalogue does not list (the precheck classes, rule
failures) is off-catalogue. Which unhit cells are unreachable is a human finding: a ``--unreachable`` file lists them.

Rego: ``opa eval --coverage`` on a sample of the tenants, per package, as the covered and total lines of each file.
"""
from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

TARGET_HITS = 50
SAMPLE_EVERY = 100  # the 1% sample of the plan


def catalogue_cells(provider: str) -> dict[str, set[str]]:
    """``{policy_id: {"verdict/reason_code", ...}}`` from the shipped catalogue of the provider."""
    if provider == "m365":
        from azure_tenant_audit.value_rules import catalogue as module
        policies = module.catalogue()["policies"]
    else:
        from azure_tenant_audit.value_rules.gws import catalogue as module
        policies = module.catalogue()["policies"]
    out: dict[str, set[str]] = {}
    for policy_id, row in policies.items():
        out[policy_id] = {f"{cell['verdict']}/{cell['reason_code']}" for cell in row["cells"].values()}
    return out


_CELL = re.compile(r"(?:MS|GWS)\.[A-Z0-9]+\.[0-9]+\.[0-9]+v[0-9]+\|(?:met|not_met|not_applicable|not_assessed)/[a-z0-9_]+")


def load_unreachable(document: Any) -> list[str]:
    """The cells of an unreachable list: ``scripts/scuba-parity-unreachable.json`` (``{"cells": [{"cell", "reason"}]}``,
    every cell with the rule line that cannot produce it) or a bare list of cell strings. Raises ``ValueError``."""
    items = document.get("cells") if isinstance(document, dict) else document
    if not isinstance(items, list):
        raise ValueError("unreachable: expected a list of cells")
    cells = []
    for item in items:
        if isinstance(item, dict):
            if set(item) != {"cell", "reason"} or not isinstance(item["reason"], str) or not item["reason"].strip():
                raise ValueError("unreachable: each entry needs a cell and a reason")
            item = item["cell"]
        if not isinstance(item, str) or not _CELL.fullmatch(item):
            raise ValueError("unreachable: a cell is written policy|verdict/reason_code")
        cells.append(item)
    if len(set(cells)) != len(cells):
        raise ValueError("unreachable: a cell is listed twice")
    return cells


def cells_of_provider(cells: Iterable[str], provider: str) -> list[str]:
    """The cells of an unreachable list that belong to ``provider``; the shipped list names both providers' cells."""
    return [cell for cell in cells if cell.startswith("GWS.") == (provider == "gws")]


def cell_hits(cells: dict[str, Any]) -> dict[str, int]:
    """``{"policy|verdict/reason": hits}`` from an aggregate's ``cells`` mapping (every CISA class and category)."""
    return {f"{policy}|{cell}": sum(n for by_category in by_class.values() for n in by_category.values())
            for policy, by_cell in sorted(cells.items()) for cell, by_class in sorted(by_cell.items())}


def cell_coverage(cells: dict[str, Any], catalogue: dict[str, set[str]], unreachable: Iterable[str] = ()) -> dict[str, Any]:
    """Hits per (policy, cell) from an aggregate's ``cells`` mapping, against the catalogue. A listed cell is neither
    unhit nor thin; one that a judgement hits anyway is reported in ``cells_unreachable_hit`` with its count (its
    listing says which tenant shape reaches it, a vector value no real export writes, or it is a wrong listing)."""
    hits: dict[str, dict[str, int]] = {}
    for key, total in cell_hits(cells).items():
        policy, cell = key.split("|", 1)
        hits.setdefault(policy, {})[cell] = total
    skip = set(unreachable)
    unhit, thin, off = [], [], []
    for policy in sorted(catalogue):
        for cell in sorted(catalogue[policy]):
            count = hits.get(policy, {}).get(cell, 0)
            key = f"{policy}|{cell}"
            if key in skip:
                continue
            if count == 0:
                unhit.append(key)
            elif count < TARGET_HITS:
                thin.append({"cell": key, "hits": count})
    for policy in sorted(hits):
        for cell in sorted(hits[policy]):
            if cell not in catalogue.get(policy, set()):
                off.append({"cell": f"{policy}|{cell}", "hits": hits[policy][cell]})
    # A cell listed unreachable that a judgement hit is a wrong listing: reported, so the list is corrected.
    contradicted = [{"cell": key, "hits": hits[key.split("|", 1)[0]][key.split("|", 1)[1]]} for key in sorted(skip)
                    if hits.get(key.split("|", 1)[0], {}).get(key.split("|", 1)[1], 0)]
    listed = sum(len(c) for c in catalogue.values())
    reached = sum(1 for p, cs in catalogue.items() for c in cs if hits.get(p, {}).get(c, 0) > 0)
    return {"target_hits": TARGET_HITS, "catalogue_cells": listed, "cells_hit": reached,
            "cells_unhit": unhit, "cells_thin": thin, "cells_off_catalogue": off,
            "cells_unreachable": sorted(skip), "cells_unreachable_hit": contradicted}


def rego_coverage(opa: Path, package: str, rego_paths: list[Path], tenants: list[dict], *,
                  v0_compatible: bool = False, timeout: int = 300, now_ns: int | None = None) -> dict[str, Any]:
    """``{"files": {name: {"covered", "total"}}, "covered", "total"}`` for one batched evaluation of ``package``."""
    from scuba_parity.opa_batch import clock
    query = f"[rows | tenant := input.tenants[_]; rows := data.{package}.tests with input as tenant{clock(now_ns)}]"
    command = [str(opa), "eval", "--coverage", "--format", "json", "--stdin-input"]
    if v0_compatible:
        command.append("--v0-compatible")
    for path in rego_paths:
        command.extend(["--data", str(path)])
    command.append(query)
    proc = subprocess.run(command, input=json.dumps({"tenants": tenants}, allow_nan=False), capture_output=True,
                          text=True, timeout=timeout, check=False)
    if proc.returncode and len(tenants) > 1:
        # One tenant's input can make upstream Rego raise (eval_conflict_error) and fail the whole batch: measure the
        # coverage of the tenants that evaluate, which is what the sweep's upstream_error rows leave judged.
        from scuba_parity.opa_batch import evaluate
        good = []
        for tenant in tenants:
            try:
                evaluate(opa, package, rego_paths, [tenant], v0_compatible=v0_compatible, timeout=timeout, now_ns=now_ns)
            except RuntimeError:
                continue
            good.append(tenant)
        if good and len(good) < len(tenants):
            return rego_coverage(opa, package, rego_paths, good, v0_compatible=v0_compatible, timeout=timeout,
                                 now_ns=now_ns)
    if proc.returncode:
        raise RuntimeError(f"OPA coverage failed: {(proc.stderr or proc.stdout).strip()[:300]}")
    files = json.loads(proc.stdout)["coverage"]["files"]
    parts: dict[str, list[int]] = {}
    for path, data in files.items():  # one file can arrive as two entries (covered, not covered) with and without a leading /
        held = parts.setdefault(Path(path).name, [0, 0])
        held[0] += int(data.get("covered_lines", 0))
        held[1] += int(data.get("not_covered_lines", 0))
    named = {name: {"covered": c, "total": c + m} for name, (c, m) in parts.items()}
    return {"files": dict(sorted(named.items())), "covered": sum(f["covered"] for f in named.values()),
            "total": sum(f["total"] for f in named.values())}


def merge_rego(parts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Combine per-package coverage (the Utils file appears in every package, its best figure is kept)."""
    files: dict[str, dict[str, int]] = {}
    for part in parts:
        for name, figure in part["files"].items():
            held = files.get(name)
            if held is None or figure["covered"] > held["covered"]:
                files[name] = dict(figure)
    covered, total = sum(f["covered"] for f in files.values()), sum(f["total"] for f in files.values())
    return {"files": dict(sorted(files.items())), "covered": covered, "total": total,
            "percent": round(100 * covered / total, 2) if total else None}


def pass2_boosts(coverage: dict[str, Any], sections_of: dict[str, list[str]], *,
                 mix: tuple[float, float, float] = (0.2, 0.2, 0.6)) -> list[dict[str, Any]]:
    """The ``boosts`` of a pass 2 spec: every section a policy with unhit or thin cells cites draws mostly boundary
    values. Coarse by design: the model has no map from a cell to a field, so the unit of boost is the section."""
    wanted = {item.split("|", 1)[0] for item in coverage["cells_unhit"]}
    wanted |= {item["cell"].split("|", 1)[0] for item in coverage["cells_thin"]}
    sections = sorted({s for policy in wanted for s in sections_of.get(policy, ())})
    return [{"section": section, "path": "", "mix": list(mix), "mutators": []} for section in sections]
