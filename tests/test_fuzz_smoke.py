"""Smoke test for the local fuzz harnesses (fuzz/): every target imports and takes a few seed inputs.

The harnesses do not need Atheris (the fallback engine runs them too), so this runs wherever the fuzz/ tree exists.
Inputs are synthetic only; nothing is written outside a temporary sandbox and nothing touches the network.
"""
from __future__ import annotations

import importlib
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytestmark = pytest.mark.skipif(not (ROOT / "fuzz" / "run.py").is_file(), reason="the fuzz/ tree is not in this checkout")

# Which seed files each target gets in the smoke run: one small sample and two edit streams (offline replay costs
# seconds per document, so it takes the smallest sample only).
SMOKE = {
    "graph_normalise": ("seed-000.json", "seed-007.json", "edit-001.bin", "edit-003.bin"),
    "google_normalise": ("seed-000.json", "edit-001.bin", "edit-003.bin"),
    "offline_replay": ("seed-002.json", "edit-002.bin"),
    "bundle_verify": ("edit-000.bin", "edit-002.bin"),
}


def test_every_target_is_covered() -> None:
    from fuzz.targets import TARGETS

    assert set(SMOKE) == set(TARGETS)


@pytest.mark.parametrize("target", sorted(SMOKE))
def test_harness_takes_seed_inputs(target: str) -> None:
    from fuzz import seeds

    module = importlib.import_module(f"fuzz.targets.{target}")
    assert module.NAME == target
    assert isinstance(module.EXPECTED, tuple)
    rows = dict(seeds.seeds_for(target))
    for name in SMOKE[target]:
        module.TestOneInput(rows[name])
    module.TestOneInput(b"")
    module.TestOneInput(b"{")


def test_seed_corpus_is_deterministic() -> None:
    from fuzz import seeds

    first = {target: seeds.seeds_for(target) for target in SMOKE}
    seeds.m365_documents.cache_clear()
    seeds.gws_documents.cache_clear()
    second = {target: seeds.seeds_for(target) for target in SMOKE}
    assert first == second
    assert len(first["graph_normalise"]) == 11 + 8
    assert len(first["google_normalise"]) == 7 + 8


def test_guards_flag_network_and_outside_writes(tmp_path: Path) -> None:
    from fuzz import common

    outside = tmp_path / "outside.txt"
    with common.sandbox() as root:
        (root / "inside.txt").write_text("fine", encoding="utf-8")
        with pytest.raises(common.SandboxViolation, match="outside the sandbox"):
            outside.write_text("no", encoding="utf-8")
        with pytest.raises(common.SandboxViolation, match="network"):
            socket.create_connection(("127.0.0.1", 9), timeout=1)
        common.acknowledge()
    assert not outside.exists()
    outside.write_text("guards are off again", encoding="utf-8")
