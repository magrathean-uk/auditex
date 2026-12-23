"""The parity figure (plan D15) from merged aggregates: counts, headline, per-policy table, pins. Deterministic: the
same aggregates give the same bytes (no timestamps, sorted keys)."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from typing import Any

from .compare import CATEGORIES

SCHEMA = "auditex-scuba-parity-summary/1"
MANUAL = "manual"
DOCUMENTED = "documented_divergence"
NOT_EXPRESSIBLE = "not_expressible"
# Categories that are neither agreement nor an explained difference: each one is an open item before publishing.
OPEN = ("disagreement", "auditex_row_invalid", "auditex_not_assessed", "auditex_decided", "release_delta",
        "cisa_only", "auditex_only")
# Upstream may fail on a rare input; above this share of the tenants the figure no longer speaks for the run.
MAX_UPSTREAM_ERROR_SHARE = 0.01


def new_aggregate() -> dict[str, Any]:
    return {"tenants": 0, "rendered": 0, "unrenderable": 0, "harness": 0, "upstream_errors": 0, "invalid_bundles": 0, "lane_b_checked": 0,
            "lane_b_differences": 0, "lane_b": {}, "lane_b_not_expressible": 0, "lane_b_ne": {}, "cells": {}}


def add_cell(aggregate: dict[str, Any], policy: str, cell: str, cisa: str, category: str) -> None:
    by_category = aggregate["cells"].setdefault(policy, {}).setdefault(cell, {}).setdefault(cisa, {})
    by_category[category] = by_category.get(category, 0) + 1


def merge_aggregates(parts: list[dict[str, Any]]) -> dict[str, Any]:
    out = new_aggregate()
    for part in parts:
        for key in ("tenants", "rendered", "unrenderable", "harness", "upstream_errors", "invalid_bundles", "lane_b_checked", "lane_b_differences"):
            out[key] += part[key]
        out["lane_b_not_expressible"] += part.get("lane_b_not_expressible", 0)  # absent from shards before PARITY-GEN2
        for name in ("lane_b", "lane_b_ne"):
            for policy, n in part.get(name, {}).items():
                out[name][policy] = out[name].get(policy, 0) + n
        for policy, by_cell in part["cells"].items():
            for cell, by_class in by_cell.items():
                for cisa, by_category in by_class.items():
                    for category, n in by_category.items():
                        target = out["cells"].setdefault(policy, {}).setdefault(cell, {}).setdefault(cisa, {})
                        target[category] = target.get(category, 0) + n
    return out


def _split(category: str) -> tuple[str, str | None]:
    base, _, kind = category.partition(":")
    return base, kind or None


def policy_counts(aggregate: dict[str, Any]) -> dict[str, dict[str, int]]:
    """Per policy: count of each category; ``documented_divergence`` also split as ``documented_divergence:<kind>``."""
    out: dict[str, dict[str, int]] = {}
    for policy, by_cell in aggregate["cells"].items():
        counts = out.setdefault(policy, {})
        for by_class in by_cell.values():
            for by_category in by_class.values():
                for category, n in by_category.items():
                    base, kind = _split(category)
                    counts[base] = counts.get(base, 0) + n
                    if kind:
                        counts[f"{base}:{kind}"] = counts.get(f"{base}:{kind}", 0) + n
    return out


def figure(counts: dict[str, int]) -> dict[str, Any]:
    """The headline for one set of counts: agree over all judgements where a side decided, minus not_expressible,
    manual and neither_decided."""
    judgements = sum(v for k, v in counts.items() if ":" not in k)
    undecided = counts.get("neither_decided", 0) + counts.get(MANUAL, 0)
    not_expressible = counts.get(f"{DOCUMENTED}:{NOT_EXPRESSIBLE}", 0)
    denominator = judgements - undecided - not_expressible
    agree = counts.get("agree", 0)
    return {"judgements": judgements, "scored": denominator, "agree": agree,
            "agreement": round(agree / denominator, 6) if denominator > 0 else None,
            "open": sum(counts.get(c, 0) for c in OPEN)}


def summarise(aggregates: dict[str, dict[str, Any]], *, pins: dict[str, Any], specs: dict[str, Any],
              coverage: dict[str, Any] | None = None, harness_clusters: int = 0,
              incomplete: Collection[str] = ()) -> dict[str, Any]:
    """``aggregates`` is ``{provider: merged aggregate}``; the result is the document written as summary.json.
    ``incomplete`` names the providers whose shards are not one whole set. Such a run, one that did not try the number
    of tenants its spec asks for, and one with a tenant that could not be rendered (it was counted, but nobody judged
    it) are never publishable."""
    providers: dict[str, Any] = {}
    for provider in sorted(aggregates):
        agg = aggregates[provider]
        per_policy = policy_counts(agg)
        total: dict[str, int] = {}
        for counts in per_policy.values():
            for key, n in counts.items():
                total[key] = total.get(key, 0) + n
        head = figure(total)
        manual = sorted(p for p, c in per_policy.items() if c.get(MANUAL))
        providers[provider] = {
            "tenants": agg["tenants"], "rendered": agg["rendered"], "unrenderable": agg["unrenderable"],
            "harness_failures": agg["harness"], "upstream_errors": agg["upstream_errors"],
            "invalid_bundles": agg["invalid_bundles"],
            "lane_b": {"checked": agg["lane_b_checked"], "differences": agg["lane_b_differences"],
                       "policies": dict(sorted(agg["lane_b"].items())),
                       "not_expressible": agg.get("lane_b_not_expressible", 0),
                       "not_expressible_policies": dict(sorted(agg.get("lane_b_ne", {}).items()))},
            "headline": head,
            "counts": {c: total.get(c, 0) for c in CATEGORIES if c != "release_delta" or total.get(c)}
            | {"manual": total.get(MANUAL, 0)},
            "documented_by_kind": {k.split(":", 1)[1]: n for k, n in sorted(total.items()) if k.startswith(DOCUMENTED + ":")},
            "manual_policies": manual,
            "policies": {p: {**{k: v for k, v in sorted(c.items())}, "scored": figure(c)["scored"],
                             "agreement": figure(c)["agreement"]} for p, c in sorted(per_policy.items())},
            "publishable": (head["open"] == 0 and agg["lane_b_differences"] == 0 and agg["harness"] == 0
                            and agg["unrenderable"] == 0
                            and head["scored"] > 0 and provider not in incomplete
                            and agg["tenants"] == (specs.get(provider) or {}).get("count")
                            and agg["upstream_errors"] <= agg["tenants"] * MAX_UPSTREAM_ERROR_SHARE),
        }
    return {"schema": SCHEMA, "pins": pins, "specs": specs, "providers": providers,
            "harness_clusters": harness_clusters, "coverage": coverage}


def coverage_brief(cells: dict[str, Any]) -> dict[str, Any]:
    """The counts of a ``coverage.cell_coverage`` result, for the summary (the lists stay in coverage.json)."""
    return {"target_hits": cells["target_hits"], "catalogue_cells": cells["catalogue_cells"],
            "cells_hit": cells["cells_hit"], "unhit": len(cells["cells_unhit"]), "thin": len(cells["cells_thin"]),
            "off_catalogue": len(cells["cells_off_catalogue"]), "unreachable": len(cells["cells_unreachable"]),
            "unreachable_hit": len(cells.get("cells_unreachable_hit", ()))}


def digest(document: Any) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def render_markdown(doc: dict[str, Any]) -> str:
    lines = ["# SCuBA parity sweep", "", "Pins: " + ", ".join(f"{k} {v}" for k, v in sorted(doc["pins"].items())) + ".", ""]
    for provider, block in doc["providers"].items():
        head = block["headline"]
        requested = (doc["specs"].get(provider) or {}).get("count", "an unknown number")
        pct = "n/a" if head["agreement"] is None else f"{head['agreement'] * 100:.4f}%"
        lines += [f"## {provider}", "",
                  f"Tenants {block['tenants']} of {requested} requested (rendered {block['rendered']}, harness failures "
                  f"{block['harness_failures']}, upstream errors {block['upstream_errors']}, invalid replay bundles {block['invalid_bundles']}). Agreement {pct} ({head['agree']} of {head['scored']} scored "
                  f"judgements); open {head['open']}; lane B differences {block['lane_b']['differences']} "
                  f"over {block['lane_b']['checked']} tenants (not expressible on one view, classified: "
                  f"{block['lane_b'].get('not_expressible', 0)}). Publishable: {'yes' if block['publishable'] else 'no'}.",
                  "", "| category | judgements |", "|---|---|"]
        lines += [f"| {c} | {n} |" for c, n in block["counts"].items()]
        lines += [f"| documented_divergence ({k}) | {n} |" for k, n in block["documented_by_kind"].items()]
        if block["manual_policies"]:
            lines += ["", "Manual (not scored): " + ", ".join(block["manual_policies"]) + "."]
        lines += ["", "| policy | agree | open | scored | agreement |", "|---|---|---|---|---|"]
        for policy, row in block["policies"].items():
            opened = sum(row.get(c, 0) for c in OPEN)
            ag = "-" if row["agreement"] is None else f"{row['agreement'] * 100:.2f}%"
            lines.append(f"| {policy} | {row.get('agree', 0)} | {opened} | {row['scored']} | {ag} |")
        lines.append("")
    cov = doc.get("coverage")
    if cov:
        cells = cov.get("cells") or {}
        for provider, c in sorted(cells.items()):
            lines.append(f"Coverage {provider}: {c['cells_hit']} of {c['catalogue_cells']} catalogue cells hit; "
                         f"{c['unhit']} unhit, {c['thin']} below {c['target_hits']} hits.")
        for provider, c in sorted((cov.get("rego") or {}).items()):
            lines.append(f"Rego lines {provider}: {c['covered']} of {c['total']} ({c['percent']}%) on the sample.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
