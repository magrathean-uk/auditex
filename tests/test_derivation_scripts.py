"""The generators of the evidence shapes and of the ScubaGear pruning proof do each step once.

Constructed packs and Rego files; OPA is replaced by a stand-in, so neither OPA nor a ScubaGear checkout is needed. The
byte-for-byte regeneration of the shipped proof is `test_proof_matches_pinned_rego` in `test_scubagear_export.py`.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
from hashlib import sha256
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SHAPES = ROOT / "tests" / "fixtures" / "scuba-projection-shapes-v7.json"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _row(*evidence: tuple[str, str, object]) -> str:
    # The first evidence entry of a prompt is the policy itself, which the derivation passes over.
    entries = [{"id": "P1", "section": "policy", "observed": {}},
               *({"id": key, "section": section, "observed": observed} for key, section, observed in evidence)]
    return json.dumps({"messages": [{"role": "user", "content": json.dumps({"evidence": entries})}]}) + "\n"


def test_projection_shapes_drop_the_derived_names_without_rebuilding_their_set(tmp_path, monkeypatch) -> None:
    module = _load("derive-scuba-projection-shapes")

    class BuiltOnce(tuple):
        def __iter__(self):
            raise AssertionError("the derived names were built again")

    monkeypatch.setattr(module, "ENUM_NAME_KEYS", BuiltOnce(module.ENUM_NAME_KEYS))
    names = {f"{key}_name": "constructed" for key in ("SharingCapability", "DefaultLinkPermission")}
    (tmp_path / "train.jsonl").write_text(
        _row(("E1", "SPO_tenant", [{"SharingCapability": 2, "Nested": [{"DefaultLinkPermission": 1, **names}], **names}]))
        + _row(("E2", "SPO_tenant", [{"SharingCapability": 0, "Nested": [{"DefaultLinkPermission": 1}]}]),
               ("E3", "SPO_tenant", [])))
    (tmp_path / "test.jsonl").write_text(_row(("E4", "SPO_tenant", [{"SharingCapability": 1, "Other_name": "kept"}])))

    golden = module.derive(tmp_path)

    nested = {"object": {"SharingCapability": "int",
                         "Nested": {"array": ['{"object":{"DefaultLinkPermission":"int"}}']}}}
    shapes = [{"array": [module.canonical(nested)]}, {"array": []},
              {"array": ['{"object":{"Other_name":"str","SharingCapability":"int"}}']}]
    assert golden["sections"]["SPO_tenant"] == sorted(shapes, key=module.canonical)
    assert golden["enum_domains"]["SPO_tenant"] == {"[].Nested[].DefaultLinkPermission": ["1"],
                                                    "[].SharingCapability": ["0", "1", "2"]}
    # The first line that holds a shape is its witness, in the order the pack gives them.
    assert list(golden["witnesses"]["SPO_tenant"].items()) == [
        (sha256(module.canonical(shape).encode()).hexdigest(), {"file": file, "line": line, "evidence_id": key})
        for shape, (file, line, key) in zip(shapes, (("train.jsonl", 1, "E1"), ("train.jsonl", 2, "E3"),
                                                      ("test.jsonl", 1, "E4")), strict=True)]


@pytest.fixture
def prune(tmp_path, monkeypatch):
    """The pruning generator, twelve constructed Rego files and the paths that the stand-in for OPA was given."""
    module = _load("derive-scubagear-prune-table")
    rego = tmp_path / "Rego"
    (rego / "Utils").mkdir(parents=True)
    for index in range(12):
        (rego / ("Utils" if index % 2 else "") / f"File{index}.rego").write_text(f"package file{index}\n")
    parsed: list[Path] = []

    def run(command, **kwargs):
        if command[1] == "version":
            return subprocess.CompletedProcess(command, 0, "Version: 1.20.2\n", "")
        parsed.append(Path(command[-1]))
        return subprocess.CompletedProcess(command, 0, '{"rules": []}', "")

    opa = tmp_path / "opa"
    opa.touch()
    monkeypatch.setenv("AUDITEX_TEST_OPA", str(opa))
    monkeypatch.setattr(module.subprocess, "run", run)
    return module, rego, parsed


def test_pruning_from_a_directory_gives_opa_the_files_and_reads_no_text(prune, monkeypatch) -> None:
    module, rego, parsed = prune
    read_text = Path.read_text

    def refuse_rego(path, *args, **kwargs):
        assert path.suffix != ".rego", f"read {path.name} as text"
        return read_text(path, *args, **kwargs)

    def refuse_directory(*args, **kwargs):
        raise AssertionError("made a temporary directory")

    monkeypatch.setattr(Path, "read_text", refuse_rego)
    monkeypatch.setattr(module.tempfile, "TemporaryDirectory", refuse_directory)
    module.derive(rego, SHAPES)
    assert len(parsed) == 12 and sorted(parsed) == sorted(rego.rglob("*.rego"))


def test_pruning_decides_once_whether_a_descriptor_is_accepted(prune, monkeypatch) -> None:
    module, rego, _ = prune
    descriptors = json.loads(SHAPES.read_text(encoding="utf-8"))["sections"]
    expected = [module._json(descriptor) for section in module.SECTIONS for descriptor in descriptors[section]]
    canonicalised = []
    original = module._json

    def count(value):
        canonicalised.append(original(value))
        return canonicalised[-1]

    monkeypatch.setattr(module, "_json", count)
    module.derive(rego, SHAPES)
    assert canonicalised == expected and len(expected) == 305


def test_pruning_ignores_a_descriptor_that_is_not_accepted(prune, tmp_path) -> None:
    module, rego, _ = prune
    data = json.loads(SHAPES.read_text(encoding="utf-8"))
    data["sections"]["org_config"].append({"array": ['{"object":{"NeverAccepted":"str"}}']})
    changed = tmp_path / "shapes.json"
    changed.write_text(json.dumps(data), encoding="utf-8")
    assert module.derive(rego, changed) == module.derive(rego, SHAPES)
