"""The fixture builders rebuild the committed value-rule fixtures byte for byte, or write nothing.

The original sources are not in the repository. These tests rebuild them from the committed fixtures and add synthetic
rows: held-out controls, and fillers up to the size of the original corpus.
"""
from __future__ import annotations

import importlib.util
import json
import lzma
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/value-rules"
STAGES = ("v2", "v39", "s4", "s5", "s6", "s7", "s8", "s9")
PACK = "20261030-oracle-pack-v10/"
SPLITS = {"pack-train": "train", "packlic-train": "train", "pack-validation": "validation"}
OUTPUTS = ("vectors-v391-sample.jsonl.xz", "label-overrides-a2-v391-sample.jsonl", "manifest-v391-sample.json")
# The sample as it was built from the original corpus on 5 November 2026, before the reviews changed it.
SELECTED_SHA256 = "c7af2f217d305b4a7757ba5150fcd397a7792cac78e2a5229908d0ea55767a49"


def script(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(path: Path) -> list[dict]:
    payload = lzma.decompress(path.read_bytes()) if path.suffix == ".xz" else path.read_bytes()
    return [json.loads(line) for line in payload.splitlines()]


# ---- Stage fixtures ----

@pytest.fixture(scope="module")
def mixed_source(tmp_path_factory):
    """The retained rows of every stage in turn, with held-out controls for every policy of each stage."""
    lines = []
    for stage in STAGES:
        controls = {}
        for row in read(FIXTURES / f"vectors-{stage}.jsonl.xz"):
            # The builders drop the origin metadata; put back valid values for each retained source kind.
            split = SPLITS.get(row["source_kind"])
            row = {**row, "origin": "synthetic mixed source", "split": split,
                   "source_file": f"{PACK}{split}.jsonl" if split else "constructed by v39_vectors.py"}
            lines.append(row)
            controls[row["policy"]] = row
        for policy, row in controls.items():
            lines.append({**row, "vector_id": f"held-out-test:{stage}:{policy}", "source_kind": "pack-test",
                          "split": "test", "source_file": f"{PACK}test.jsonl"})
            lines.append({**row, "vector_id": f"held-out-pilot:{stage}:{policy}", "source_kind": "aad-frozen",
                          "split": "test", "source_file": "sealed pilot"})
    source = tmp_path_factory.mktemp("mixed") / "source.jsonl"
    source.write_text("".join(json.dumps(row) + "\n" for row in lines), encoding="utf-8")
    return source


@pytest.mark.parametrize("name,fixture,manifest", [
    ("build-value-rule-fixture", "vectors-v39.jsonl.xz", "manifest.json"),
    ("build-value-rule-fixture-s8", "vectors-s8.jsonl.xz", "manifest-s8.json")])
def test_stage_is_rebuilt_from_a_source_that_holds_every_stage(mixed_source, tmp_path, name, fixture, manifest):
    target = tmp_path / fixture
    built = script(name).build(mixed_source, target)
    assert target.read_bytes() == (FIXTURES / fixture).read_bytes()
    reviewed = json.loads((FIXTURES / manifest).read_text())[fixture]
    inputs = {"source_sha256", "policy_subset_sha256"}
    assert {k: v for k, v in built.items() if k not in inputs} == {k: v for k, v in reviewed.items() if k not in inputs}


# ---- The reviewed v3.9.1 sample ----

def without_review(sample: list[dict], overlay: list[dict]) -> list[dict]:
    """The sample before the reviews: no additions, and every edited field as it was."""
    added = {line["add"]["vector_id"] for line in overlay if "add" in line}
    rows = {row["vector_id"]: row for row in deepcopy(sample) if row["vector_id"] not in added}
    for line in overlay:
        if "edit" in line:
            edit = line["edit"]
            row = rows[edit["vector_id"]]
            for field in edit["after"]:
                del row[field]
            row.update(edit["before"])
            for section in edit["sections_added"]:
                del row["sections"][section]
    return list(rows.values())


@pytest.fixture(scope="module")
def selected():
    return without_review(read(FIXTURES / OUTPUTS[0]), read(FIXTURES / "review-overlay-v391.jsonl"))


# The original rows held more fields, so their lengths ranked differently. These two were longer than the row
# ``noscuba_advanced_rn_artefact`` of the same divergence, which is why the sample holds that row.
LONGER = {f"constructed:MS.SECURITYSUITE.3.2v1:noscuba_workload_{name}" for name in ("absent", "null")}
SOURCE_ROWS = 26898


@pytest.fixture(scope="module")
def corpus(selected):
    """As many lines as the original corpus: the selected rows, longer rows of the same cells, and held-out rows."""
    lines, cells = {}, {}
    for row in selected:
        if row["origin"] == "a2-constructed":
            continue
        pad = b" " * 200 if row["vector_id"] in LONGER else b""
        lines[row["vector_id"]] = json.dumps(row).encode() + pad + b"\n"
        cells.setdefault((row["policy"], row["rule_cell"]), []).append(row)
    for rows in cells.values():
        if len(rows) > 1:
            decoy = {**rows[0], "vector_id": "decoy:" + rows[0]["vector_id"]}
            lines[decoy["vector_id"]] = json.dumps(decoy).encode() + b" " * 100_000 + b"\n"
    overridden = [entry["vector_id"] for entry in read(FIXTURES / "label-overrides-a2-s9.jsonl")]
    for vector_id in (*overridden, *(f"held-out:{n}" for n in range(SOURCE_ROWS))):
        if len(lines) == SOURCE_ROWS:
            break
        lines.setdefault(vector_id, json.dumps({"vector_id": vector_id, "source_kind": "pack-test"}).encode() + b"\n")
    return list(lines.values())


@pytest.fixture
def rebuild(tmp_path):
    """Run the builder over files that already hold something: (source lines, changed A2 lines) -> output folder."""
    a2, out = tmp_path / "a2", tmp_path / "out"
    a2.mkdir()
    out.mkdir()
    for name in OUTPUTS:
        (out / name).write_bytes(b"kept")
    builder = script("build-value-rule-sample-v391")

    def run(lines, *, overrides=None, vectors=None):
        source = tmp_path / "vectors.jsonl"
        source.write_bytes(b"".join(lines))
        (a2 / "a2-label-overrides.jsonl").write_bytes(b"".join(A2_OVERRIDES if overrides is None else overrides))
        (a2 / "a2-vectors.jsonl").write_bytes(b"".join(A2_VECTORS if vectors is None else vectors))
        builder.build(source, a2, out)

    run.builder, run.source, run.out = builder, tmp_path / "vectors.jsonl", out
    return run


A2_VECTORS = (FIXTURES / "vectors-a2-constructed.jsonl").read_bytes().splitlines(keepends=True)
# The original has 190 overrides; the repository keeps 128, and the others belong to held-out rows.
A2_OVERRIDES = (FIXTURES / "label-overrides-a2-s9.jsonl").read_bytes().splitlines(keepends=True)
A2_OVERRIDES += [json.dumps({"vector_id": f"held-out:{n}"}).encode() + b"\n" for n in range(190 - len(A2_OVERRIDES))]


def refused(rebuild, match, *args, **kwargs):
    with pytest.raises(ValueError, match=match):
        rebuild(*args, **kwargs)
    assert {path.name: path.read_bytes() for path in rebuild.out.iterdir()} == dict.fromkeys(OUTPUTS, b"kept")


def test_the_overlay_starts_from_the_sample_as_it_was_selected(selected):
    canonical = script("build-value-rule-sample-v391").canonical
    payload = lzma.compress(b"".join(canonical(row) for row in selected), preset=6)
    assert sha256(payload).hexdigest() == SELECTED_SHA256


def test_sample_is_rebuilt_byte_for_byte(corpus, rebuild):
    rebuild(corpus)
    for name in OUTPUTS[:2]:
        assert (rebuild.out / name).read_bytes() == (FIXTURES / name).read_bytes()
    built, reviewed = (json.loads((folder / OUTPUTS[2]).read_text()) for folder in (rebuild.out, FIXTURES))
    assert built["source_vectors_sha256"] == sha256(rebuild.source.read_bytes()).hexdigest()
    inputs = {"source_vectors_sha256", "a2_label_overrides_sha256"}
    assert {k: v for k, v in built.items() if k not in inputs} == {k: v for k, v in reviewed.items() if k not in inputs}


def test_empty_or_truncated_sources_are_refused(corpus, rebuild):
    refused(rebuild, "0 rows, expected 26898", [])
    refused(rebuild, "26897 rows, expected 26898", corpus[:-1])
    refused(rebuild, "line 26898: not a complete JSON row", [*corpus[:-1], corpus[-1][:-10]])
    refused(rebuild, "0 rows, expected 190", corpus, overrides=[])
    refused(rebuild, "2 rows, expected 3", corpus, vectors=A2_VECTORS[:-1])


def test_conflicting_ids_are_refused(corpus, rebuild):
    first = json.loads(corpus[0])
    conflict = json.dumps({**first, "rule_verdict": "met"}).encode() + b"\n"
    refused(rebuild, "line 26898: duplicate vector id " + first["vector_id"], [*corpus[:-1], conflict])
    refused(rebuild, "line 26898: no vector id", [*corpus[:-1], b'{"source_kind":"pack-test"}\n'])
    refused(rebuild, "line 190: duplicate vector id", corpus, overrides=[*A2_OVERRIDES[:-1], A2_OVERRIDES[0]])
    refused(rebuild, "not in the source: elsewhere", corpus,
            overrides=[*A2_OVERRIDES[:-1], b'{"vector_id":"elsewhere"}\n'])
    refused(rebuild, "line 3: duplicate vector id", corpus, vectors=[*A2_VECTORS[:-1], corpus[0]])
    added = json.loads(rebuild.builder.OVERLAY.read_bytes().splitlines()[-1])["add"]["vector_id"]
    refused(rebuild, "addition is already in the source", [*corpus[:-1], json.dumps(
        {"vector_id": added, "source_kind": "pack-test"}).encode() + b"\n"])


def test_a_changed_source_row_is_refused(corpus, rebuild):
    edits = [json.loads(line).get("edit") for line in rebuild.builder.OVERLAY.read_bytes().splitlines()]
    reviewed = next(edit["vector_id"] for edit in edits if edit and "rule_reason_text" in edit["before"])
    untouched = json.loads(corpus[0])["vector_id"]
    assert untouched not in {edit["vector_id"] for edit in edits if edit}

    def changed(vector_id):
        rows = [json.loads(line) if vector_id.encode() in line else None for line in corpus]
        return [json.dumps({**row, "rule_reason_text": "changed"}).encode() + b"\n"
                if row and row["vector_id"] == vector_id else line for row, line in zip(rows, corpus, strict=True)]

    refused(rebuild, "reviewed edit no longer matches the source: " + reviewed, changed(reviewed))
    refused(rebuild, "rebuilt files differ from the reviewed ones: sample_sha256", changed(untouched))
