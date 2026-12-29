"""Build the bounded v3.9.1 replay sample from the spec's vectors, offline and deterministic.

Usage: build-value-rule-sample-v391.py VECTORS.jsonl A2_DIRECTORY OUTPUT_DIRECTORY

VECTORS.jsonl is the spec's 26,898-vector corpus; A2_DIRECTORY holds ADDENDUM-A2's ``a2-vectors.jsonl`` and
``a2-label-overrides.jsonl``. Writes, into OUTPUT_DIRECTORY, ``vectors-v391-sample.jsonl.xz``,
``label-overrides-a2-v391-sample.jsonl`` and ``manifest-v391-sample.json``. Nothing is written unless the inputs have
the reviewed counts and distinct ids, and the two rebuilt files have the sha256 that the reviewed
``manifest-v391-sample.json`` in this checkout records. The new manifest records the sha256 of the inputs it was given.

Selection (no randomness): for every (policy, cell) of the 1,084 cells, the smallest vector, and the smallest
real pack row (train or validation) that agrees with its gold if there is one, else the second smallest vector; for every
(policy, divergence id) the smallest vector; the three constructed A2 vectors; and the exact A2 label overrides of
every selected vector. Held-out test, pilot and sealed freeze rows are never selected. The sample keeps only the
fields the replay compares.

The selected rows are in id order. ``review-overlay-v391.jsonl`` then applies what later reviews decided: each ``edit``
line changes one selected row, whose fields must still have the values under ``before``, and each ``add`` line is a
constructed Built-In Protection vector (review R003) that follows the selected rows in the order of the file.
"""
from __future__ import annotations

import json
import lzma
import sys
from hashlib import sha256
from pathlib import Path

KEEP = ("policy", "sections", "criticality", "rule_verdict", "rule_cell", "rule_reason_code", "rule_reason_text",
        "rule_cited_sections", "gold_verdict", "gold_response", "disagreement", "divergence_id", "vector_id",
        "source_kind", "origin", "parity_exempt", "pack_response_matches", "flags")
FIXTURES = Path(__file__).resolve().parents[1] / "tests/fixtures/value-rules"
REVIEWED = FIXTURES / "manifest-v391-sample.json"
OVERLAY = FIXTURES / "review-overlay-v391.jsonl"
A2_VECTORS, A2_OVERRIDES = 3, 190
SELECTABLE = {"constructed", "pack-train", "pack-validation", "packlic-train", "pbi-pack-train",
              "pbi-pack-validation", "aad-pack-train", "a2-constructed"}
REAL = {"pack-train", "pack-validation", "packlic-train", "pbi-pack-train", "pbi-pack-validation", "aad-pack-train"}


def canonical(value) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def load(raw: bytes, where: str, seen: set[str]) -> dict:
    """One JSON line whose vector id is not in ``seen`` yet."""
    try:
        row = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"{where}: not a complete JSON row") from exc
    vector_id = row.get("vector_id") if isinstance(row, dict) else None
    if not isinstance(vector_id, str) or not vector_id:
        raise ValueError(f"{where}: no vector id")
    if vector_id in seen:
        raise ValueError(f"{where}: duplicate vector id {vector_id}")
    seen.add(vector_id)
    return row


def load_all(path: Path, count: int, seen: set[str]) -> list[dict]:
    rows = [load(raw, f"{path.name} line {number}", seen)
            for number, raw in enumerate(path.read_bytes().splitlines(), 1)]
    if len(rows) != count:
        raise ValueError(f"{path.name}: {len(rows)} rows, expected {count}")
    return rows


def apply_review(sample: list[dict], source_ids: set[str]) -> list[dict]:
    """The selected rows with the reviewed edits, followed by the reviewed additions."""
    by_id = {row["vector_id"]: row for row in sample}
    seen, added = set(), []
    for number, raw in enumerate(OVERLAY.read_bytes().splitlines(), 1):
        (kind, entry), = json.loads(raw).items()
        vector_id = load(canonical(entry), f"{OVERLAY.name} line {number}", seen)["vector_id"]
        if kind == "add":
            if vector_id in source_ids:
                raise ValueError(f"reviewed addition is already in the source: {vector_id}")
            added.append(entry)
            continue
        row, before, after = by_id.get(vector_id), entry["before"], entry["after"]
        if row is None:
            raise ValueError(f"reviewed edit of a row that was not selected: {vector_id}")
        if ({key: row[key] for key in before.keys() | after.keys() if key in row} != before
                or row["sections"].keys() & entry["sections_added"].keys()):
            raise ValueError(f"reviewed edit no longer matches the source: {vector_id}")
        for key in before:
            del row[key]
        row.update(after, sections={**row["sections"], **entry["sections_added"]})
    return sample + added


def build(vectors: Path, a2: Path, out: Path) -> dict:
    reviewed = json.loads(REVIEWED.read_bytes())
    source, seen = sha256(), set()
    two_smallest: dict[tuple, list] = {}
    real: dict[tuple, tuple] = {}
    divergence: dict[tuple, tuple] = {}
    with vectors.open("rb") as handle:
        for number, raw in enumerate(handle, 1):
            source.update(raw)
            row = load(raw, f"{vectors.name} line {number}", seen)
            if row["source_kind"] not in SELECTABLE:
                continue
            key, rank = (row["policy"], row["rule_cell"]), (len(raw), row["vector_id"])
            pair = two_smallest.setdefault(key, [])
            pair.append((rank, row))
            pair.sort(key=lambda item: item[0])
            del pair[2:]
            if row["source_kind"] in REAL and row.get("disagreement") is None and row.get("gold_response") is not None:
                if key not in real or rank < real[key][0]:
                    real[key] = (rank, row)
            if row.get("divergence_id"):
                dkey = (row["policy"], row["divergence_id"])
                if dkey not in divergence or rank < divergence[dkey][0]:
                    divergence[dkey] = (rank, row)
    source_vectors = len(seen)
    if source_vectors != reviewed["source_vectors"]:
        raise ValueError(f"{vectors.name}: {source_vectors} rows, expected {reviewed['source_vectors']}")
    chosen: dict[str, dict] = {}
    for key, pair in two_smallest.items():
        chosen[pair[0][1]["vector_id"]] = pair[0][1]
        second = real[key][1] if key in real else (pair[1][1] if len(pair) > 1 else None)
        if second is not None:
            chosen[second["vector_id"]] = second
    for _rank, row in divergence.values():
        chosen[row["vector_id"]] = row
    overrides = load_all(a2 / "a2-label-overrides.jsonl", A2_OVERRIDES, set())
    unknown = {entry["vector_id"] for entry in overrides} - seen
    if unknown:
        raise ValueError(f"A2 override of a vector that is not in the source: {min(unknown)}")
    a2_rows = load_all(a2 / "a2-vectors.jsonl", A2_VECTORS, seen)
    for row in a2_rows:
        chosen[row["vector_id"]] = row
    ids = set(chosen)
    kept = [entry for entry in overrides if entry["vector_id"] in ids]
    # Every selected AAD 3.3v2 row whose gold cites a removed section must have its exact override.
    sample = apply_review([{k: chosen[i][k] for k in KEEP if k in chosen[i]} for i in sorted(ids)], seen)
    vectors_xz = lzma.compress(b"".join(canonical(row) for row in sample), preset=6)
    overrides_jsonl = b"".join(canonical(e) for e in kept)
    manifest = {
        "spec_version": "v3.9.1+A2", "source_vectors_sha256": source.hexdigest(), "source_vectors": source_vectors,
        "a2_vectors_sha256": sha256((a2 / "a2-vectors.jsonl").read_bytes()).hexdigest(),
        "a2_label_overrides_sha256": sha256((a2 / "a2-label-overrides.jsonl").read_bytes()).hexdigest(),
        "rows": len(sample), "overrides": len(kept),
        "sample_sha256": sha256(vectors_xz).hexdigest(),
        "overrides_sha256": sha256(overrides_jsonl).hexdigest(),
        "by_source": {k: sum(r["source_kind"] == k for r in sample) for k in sorted({r["source_kind"] for r in sample})},
        "cells_reached": len({(r["policy"], r["rule_cell"]) for r in sample}),
        "policies": len({r["policy"] for r in sample}),
        "selection": "per cell: smallest vector and smallest agreeing real pack row; per policy and divergence id: "
                     "smallest vector; the three A2 constructed vectors; exact A2 overrides of selected rows; "
                     "no test, pilot or sealed freeze rows; review R003 (rules-followup) adds nine constructed SS 7.x "
                     "Built-In Protection rule vectors, one per new cell",
    }
    for key in ("sample_sha256", "overrides_sha256"):
        if manifest[key] != reviewed[key]:
            raise ValueError(f"the rebuilt files differ from the reviewed ones: {key} is {manifest[key]}, "
                             f"{REVIEWED.name} records {reviewed[key]}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "vectors-v391-sample.jsonl.xz").write_bytes(vectors_xz)
    (out / "label-overrides-a2-v391-sample.jsonl").write_bytes(overrides_jsonl)
    (out / "manifest-v391-sample.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    print(json.dumps(build(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])), indent=2, sort_keys=True))
