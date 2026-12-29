"""The in-process assessors give the CLI paths' verdicts and reasons, much faster (plan D7, slice H2)."""
from __future__ import annotations

import copy
import importlib
import importlib.util
import json
import random
import statistics
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
assess = importlib.import_module("scuba_parity.assess")
synth = importlib.import_module("synth-tenants")
from synth_tenants.parity import model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

from auditex.cli import main  # noqa: E402
from auditex.rule_assessment import assess_scubagear_export  # noqa: E402
from auditex.scubagear_export import assess_export_in_memory, load_export  # noqa: E402

EXPORT = ROOT / "tests" / "fixtures" / "scubagear-export" / "mocktenant-provider-export.json"
GWS_SAMPLE = ROOT / "examples" / "google_workspace_sample.json"
PRESENT, ABSENT, MANUAL = "MS.AAD.1.1v1", "MS.AAD.999.9v1", "MS.SECURITYSUITE.5.2v1"
_spec = importlib.util.spec_from_file_location("scuba_parity_tool", ROOT / "scripts" / "scuba-parity.py")
tool = importlib.util.module_from_spec(_spec)
sys.modules["scuba_parity_tool"] = tool
_spec.loader.exec_module(tool)


def _variant(base: dict, seed: int) -> dict:
    """A seeded edit of an export: a few sections dropped, a few booleans flipped."""
    rng, doc = random.Random(seed), copy.deepcopy(base)
    sections = [key for key in doc if isinstance(doc[key], list | dict) and not key.endswith("_commands")]
    for key in rng.sample(sections, rng.randint(0, 2)):
        del doc[key]
    flags = []

    def walk(node):
        for key, child in (node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()):
            if isinstance(child, bool):
                flags.append((node, key))
            else:
                walk(child)

    walk(doc)
    for node, key in rng.sample(flags, min(len(flags), rng.randint(1, 6))):
        node[key] = not node[key]
    return doc


def test_export_in_memory_equals_the_file_path_on_50_variants(tmp_path) -> None:
    base = json.loads(EXPORT.read_text())
    documents = [base, *(_variant(base, seed) for seed in range(49))]
    seen = set()
    with assess.catalogue_cache():
        for number, document in enumerate(documents):
            path = tmp_path / f"e{number}.json"
            path.write_text(json.dumps(document))
            reference = assess_scubagear_export(path, tmp_path / f"o{number}")
            expected = assess.verdicts_of_assessment(reference)
            got = assess.assess_export(document)
            assert got == expected, number
            seen.add(json.dumps(got, sort_keys=True))
            assert len(got) == 103
            assert got["MS.SECURITYSUITE.5.2v1"] == {
                "verdict": "not_assessed", "reason_code": "data_unavailable_manual_check"}
            if number < 5:  # the parity tool's own reading of the same rows
                theirs = tool.load_auditex(document=reference)
                assert {k: (v["verdict"], v["reason_code"]) for k, v in got.items()} == {
                    k: (v["verdict"], v["reason_code"]) for k, v in theirs.items()}
    assert len(seen) > 5  # the variants do vary


@pytest.mark.parametrize("document", [{}, {"Raw": {}}, {"x": float("nan")}])
def test_export_in_memory_refuses_what_load_export_refuses(tmp_path, document) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="Invalid ScubaGear export"):
        load_export(path)
    with pytest.raises(ValueError, match="Invalid ScubaGear export"):
        assess_export_in_memory(document)


@pytest.mark.parametrize("policies", [[PRESENT], [MANUAL], [ABSENT, MANUAL, PRESENT], [PRESENT, ABSENT, MANUAL]])
def test_policy_subset_and_unknown_policy(tmp_path, policies) -> None:
    document = json.loads(EXPORT.read_text())
    selected = assess.assess_export(document, policies=policies)
    written = assess_scubagear_export(EXPORT, tmp_path / "out", policies=policies)
    assert list(selected) == [row["policy_id"] for row in written["policies"]] == policies
    assert selected == assess.verdicts_of_assessment(written)
    expected = {
        PRESENT: assess.assess_export(document)[PRESENT],
        ABSENT: {"verdict": "not_assessed", "reason_code": "policy_not_in_catalogue"},
        MANUAL: {"verdict": "not_assessed", "reason_code": "data_unavailable_manual_check"},
    }
    assert selected == {policy: expected[policy] for policy in policies}
    if ABSENT in policies:
        absent = written["policies"][policies.index(ABSENT)]
        assert (absent["validation_status"], absent["reason"]) == ("skipped", "policy_not_in_catalogue")


@pytest.mark.parametrize("policies", [[], ["nope"], [PRESENT, PRESENT]])
def test_policy_selection_refuses_empty_malformed_and_repeated_ids_on_both_paths(tmp_path, policies) -> None:
    document = json.loads(EXPORT.read_text())
    with pytest.raises(ValueError, match="Policies must be unique SCuBA policy IDs"):
        assess_scubagear_export(EXPORT, tmp_path / "out", policies=policies)
    with pytest.raises(ValueError, match="Policies must be unique SCuBA policy IDs"):
        assess.assess_export(document, policies=policies)


def test_gws_sections_equal_the_cli_path(tmp_path) -> None:
    sample = json.loads(GWS_SAMPLE.read_text())
    drops = [None, "google_directory", "google_policies", "google_setting_events", "google_sso_assignments",
             "google_dns_posture", "google_reports"]
    seen = set()
    for number, drop in enumerate(drops):
        document = {k: v for k, v in sample.items() if k != drop}
        path = tmp_path / f"s{number}.json"
        path.write_text(json.dumps(document))
        out = tmp_path / f"r{number}"
        assert main(["google", "run", "--offline", "--as-of", "2026-11-11", "--sample", str(path), "--domain",
                     "example.com", "--tenant-name", "ci", "--run-name", "g", "--out", str(out)]) == 0
        expected, sections = assess.gws_reference(out / "ci-g")
        assert len(expected) == 138
        assert assess.assess_gws_sections(sections) == expected, drop
        seen.add(json.dumps(expected, sort_keys=True))
    assert len(seen) > 3


def test_gws_small_spec_tenants_assess_deterministically() -> None:
    spec = parse_parity_spec({"family": "parity", "seed": 6102, "provider": "gws", "count": 50, "as_of": "2026-11-25",
                              "users": [10, 20]})
    gws_pools = pools.load_pools("gws")
    for index in range(50):
        sections = model.build_model(spec, index, gws_pools).sections
        first = assess.assess_gws_sections(sections)
        assert len(first) == 138 and first == assess.assess_gws_sections(sections)
        assert {v["verdict"] for v in first.values()} <= {"met", "not_met", "not_applicable", "not_assessed"}


def _median_seconds(call, runs: int) -> float:
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        call()
        times.append(time.perf_counter() - start)
    return statistics.median(times)


def test_in_process_paths_are_at_least_ten_times_faster(tmp_path) -> None:
    document = json.loads(EXPORT.read_text())
    cli = _median_seconds(lambda: assess_scubagear_export(EXPORT, tmp_path / f"t{random.random()}"), 5)
    with assess.catalogue_cache():
        assess.assess_export(document)
        fast = _median_seconds(lambda: assess.assess_export(document), 10)
    assert cli / fast >= 10, (cli, fast)
    out = tmp_path / "g"
    start = time.perf_counter()
    assert main(["google", "run", "--offline", "--as-of", "2026-11-11", "--sample", str(GWS_SAMPLE), "--domain",
                 "example.com", "--tenant-name", "ci", "--run-name", "g", "--out", str(out)]) == 0
    _, sections = assess.gws_reference(out / "ci-g")
    cli_gws = time.perf_counter() - start
    fast_gws = _median_seconds(lambda: assess.assess_gws_sections(sections), 10)
    assert cli_gws / fast_gws >= 10, (cli_gws, fast_gws)


def test_catalogue_cache_restores_and_does_not_change_answers() -> None:
    from azure_tenant_audit import scuba_precheck
    original = scuba_precheck.rule_catalogue
    document = json.loads(EXPORT.read_text())
    plain = assess.assess_export(document)
    with assess.catalogue_cache():
        assert scuba_precheck.rule_catalogue is not original
        assert assess.assess_export(document) == plain
    assert scuba_precheck.rule_catalogue is original


def test_assess_module_imports_no_network_or_tenant_code() -> None:
    text = (ROOT / "scripts" / "scuba_parity" / "assess.py").read_text()
    for needle in ("socket", "requests", "urllib", "msgraph", "googleapiclient", "tenant_bootstrap"):
        assert needle not in text
