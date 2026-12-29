"""Cluster non-agreement rows by signature (plan D10): thousands of identical rows become a few dozen clusters.

A judgement row's signature is (lane, policy, our verdict and cell, CISA class, ReportDetails template hash); a lane B
row's is (lane, policy, the two paths' cells), and a not_expressible row's adds the sections only one view carries; a harness row's is (stage, normalised error); an upstream_error row's is (error class, Rego file:line); a bundle_invalid row's is (contract issue, finding id). The cluster id is a hash of
the signature, so the same rows always give the same ids. Examples are the lowest tenant indexes, so a regeneration
gives the same list. A documented divergence can depend on the tenant, so one cluster can hold documented and open rows:
such a cluster also lists ``open_examples``, the tenants of its open rows, for the reproducer to start from.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from .summary import DOCUMENTED

EXAMPLES = 5
_DIGITS = re.compile(r"\d+")


def error_shape(text: str) -> str:
    """An error text without numbers, so one defect is one cluster whatever index or count it carried."""
    return _DIGITS.sub("#", text)[:160]


def signature(row: dict[str, Any]) -> dict[str, Any]:
    kind = row["kind"]
    if kind == "judgement":
        return {"lane": "A", "provider": row["provider"], "policy": row["policy"], "cell": row["cell"],
                "cisa": row["theirs"]["class"], "template": row["theirs"]["template"]}
    if kind == "lane_b":
        return {"lane": "B", "provider": row["provider"], "policy": row["policy"], "cell": row["cell"],
                "other": row["other_cell"]}
    if kind == "not_expressible":  # a lane B difference on a section only one view can carry: classified, not open
        return {"lane": "not_expressible", "provider": row["provider"], "policy": row["policy"], "cell": row["cell"],
                "other": row["other_cell"], "sections": row["sections"]}
    if kind == "harness":
        return {"lane": "harness", "provider": row["provider"], "stage": row["stage"], "error": error_shape(row["error"])}
    if kind == "bundle_invalid":
        return {"lane": "bundle", "provider": row["provider"], "issue": row["issue"], "finding": row["finding"]}
    if kind == "upstream_error":
        return {"lane": "upstream", "provider": row["provider"], "class": row["class"], "rego": row["rego"]}
    raise ValueError(f"unknown row kind {kind!r}")


def cluster_id(sig: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(sig, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()[:12]


def wholly_documented(item: dict[str, Any]) -> bool:
    """Whether a documented divergence explains every row of this cluster."""
    return set(item["categories"]) == {DOCUMENTED}


def cluster(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Clusters, largest first (ties by id). Each: id, signature, count, categories, tenants, examples."""
    found: dict[str, dict[str, Any]] = {}
    opened: dict[str, set[tuple[int, int]]] = {}  # cluster id: the tenants of its rows that no divergence documents
    for row in rows:
        sig = signature(row)
        key = cluster_id(sig)
        item = found.setdefault(key, {"id": key, "signature": sig, "count": 0, "categories": {}, "kinds": {},
                                      "tenants": set(), "examples": {}})
        item["count"] += 1
        label = row.get("category", row["kind"])
        item["categories"][label] = item["categories"].get(label, 0) + 1
        if label != DOCUMENTED:
            opened.setdefault(key, set()).add((row["seed"], row["index"]))
        for did in row.get("divergences", []):
            item["kinds"][did] = row.get("divergence_kinds", {}).get(did, "intended")
        item["tenants"].add((row["seed"], row["index"]))
        item["examples"].setdefault((row["seed"], row["index"]), row)
    out = []
    for item in found.values():
        examples = [{"seed": s, "index": i} for s, i in sorted(item["examples"])[:EXAMPLES]]
        out.append({"id": item["id"], "signature": item["signature"], "count": item["count"],
                    "categories": dict(sorted(item["categories"].items())),
                    "documented": dict(sorted(item["kinds"].items())), "tenants": len(item["tenants"]),
                    "examples": examples})
        if item["id"] in opened and DOCUMENTED in item["categories"]:
            out[-1]["open_examples"] = [{"seed": s, "index": i} for s, i in sorted(opened[item["id"]])[:EXAMPLES]]
    return sorted(out, key=lambda c: (-c["count"], c["id"]))
