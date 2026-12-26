"""Exercise the pinned replacement replay kit through both assessment paths."""

from __future__ import annotations

import json
import lzma
import os
from collections import Counter, defaultdict
from pathlib import Path

import pytest
from test_value_rules_replay import ANSWER, override_gold, replay

from auditex.scubagear_export import assess_export_in_memory
from azure_tenant_audit.scuba_precheck import precheck_policy
from azure_tenant_audit.value_rules import as_pack_response, assess, rule_policies
from azure_tenant_audit.value_rules.catalogue import cell_entry, cells_for, row_for
from azure_tenant_audit.value_rules.record import (
    RULE_FAILURE_CODE,
    RULE_NOT_IMPLEMENTED_CODE,
    checked,
)
from scripts.scuba_parity.compare import CISA_DECIDED, classify
from scripts.value_rule_replay_kit import (
    A2_OVERRIDES,
    A2_VECTORS,
    CONTRACT_VECTORS,
    DIVERGENCES,
    ORACLE_CASES,
    ORACLE_SPEC,
    STAGED_VECTORS,
    build,
    v1_oracle_exports,
    verify,
)

pytestmark = pytest.mark.value_rule_acceptance

# Every tenant of the oracle that ScubaGear fails and Auditex passes, each read and accepted. Any other one fails the
# replay, whatever the divergence map says about the verdict pair.
ACCEPTED_PASS_ON_FAIL = {
    # D107: the ratio meets the baseline; ScubaGear also wants two to eight Global Administrators (policy 7.1).
    "MS.AAD.7.2v1": {1, 3, 4, 5, 11, 14, 16, 19, 20, 23},
    "MS.AAD.8.2v1": {7, 9, 13, 19, 23},  # D88: nobody may invite guests
    "MS.EXO.4.3v1": {7},  # D26: the report address is written in another letter case
}
# Policies for which no oracle tenant gives the pair (ScubaGear's answer, Auditex's answer). For these the stored
# vectors that pinned ScubaGear Rego labelled have to show it.
NO_TENANT_FAILS = {"MS.AAD.3.4v1", "MS.SECURITYSUITE.2.1v1", "MS.SECURITYSUITE.2.3v1", "MS.SECURITYSUITE.4.1v1"}
NO_TENANT_PASSES = {
    "MS.AAD.1.1v1", "MS.AAD.2.1v1", "MS.AAD.2.3v1", "MS.AAD.3.1v1", "MS.AAD.3.2v2", "MS.AAD.3.6v1", "MS.AAD.3.7v1",
    "MS.AAD.3.8v1", "MS.AAD.3.9v1", "MS.AAD.7.7v1", "MS.AAD.7.9v1", "MS.AAD.9.1v1", "MS.SECURITYSUITE.2.1v1",
    "MS.SECURITYSUITE.2.3v1",
}
NEVER_DECIDED = "MS.POWERPLATFORM.2.3v1"  # no baseline text: the rule has no cell that answers met or not_met


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    selected = os.getenv("AUDITEX_REPLAY_KIT")
    if selected:
        directory = Path(selected)
    else:
        directory = tmp_path_factory.mktemp("replay") / "kit"
        build(directory)
    return verify(directory)


def _rows(kit, name):
    data = kit[name]
    if name.endswith(".xz"):
        data = lzma.decompress(data)
    return [json.loads(line) for line in data.splitlines()]


def test_frozen_contract_and_a2_vectors(kit):
    sample = _rows(kit, CONTRACT_VECTORS)
    constructed = _rows(kit, A2_VECTORS)
    base = [row for row in sample if row["origin"] != "a2-constructed"]
    vectors = base + constructed
    ids = {row["vector_id"] for row in vectors}
    assert len(ids) == len(vectors) == len(sample) == 2242
    overrides = {row["vector_id"]: row for row in _rows(kit, A2_OVERRIDES) if row["vector_id"] in ids}
    tally, reached = replay(vectors, overrides)
    assert reached == {(policy, cell) for policy in rule_policies() for cell in cells_for(policy)}
    assert len(reached) == 1090 and len({policy for policy, _ in reached}) == 102
    assert tally["a2_constructed"] == 3 and tally["a2_override_applied"] == len(overrides) == 3
    print(f"Contract replay: {len(vectors)} vectors, {len(reached)} cells, 102 policies")


@pytest.mark.parametrize("filename", STAGED_VECTORS)
def test_frozen_stage_answers(kit, filename):
    vectors = _rows(kit, filename)
    assert len({row["vector_id"] for row in vectors}) == len(vectors) > 0
    for vector in vectors:
        policy, sections = vector["policy"], vector["sections"]
        section_order = row_for(policy)["sections"]
        record = assess(policy, sections)
        checked(record)
        expected = tuple(vector["rule_" + key] for key in ANSWER[:-1])
        cited = vector["rule_cited_sections"] or section_order
        assert tuple(record[key] for key in ANSWER[:-1]) == expected, vector["vector_id"]
        assert (record["cited_sections"] or section_order) == cited, vector["vector_id"]
        detail = precheck_policy(policy, sections, list(sections), value_rules=True, absent_fields=True, empty_lists=True)
        assert detail["class"] == "value_rule", vector["vector_id"]
        assert (detail["cell"], detail["reason_code"], detail["reason_text"], detail["section"]) == (
            *expected[1:], cited), vector["vector_id"]
    print(f"{filename}: {len(vectors)} frozen rule answers")


def test_all_retained_a2_overrides(kit):
    vectors = {row["vector_id"]: row for row in _rows(kit, "vectors-s9.jsonl.xz")}
    overrides = _rows(kit, A2_OVERRIDES)
    assert len({entry["vector_id"] for entry in overrides}) == len(overrides) == 128
    for entry in overrides:
        vector = vectors[entry["vector_id"]]
        record = assess(vector["policy"], vector["sections"])
        actual = as_pack_response(record, vector["criticality"], entry["evidence_section_order"], legacy=True)
        assert actual == override_gold(vector, entry), entry["vector_id"]
    print(f"A2 citation replay: {len(overrides)} original label overrides")


def test_regenerated_inputs_match_the_v1_archive(kit, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "scripts"))
    from synth_tenants.spec import parse_parity_spec

    exports = v1_oracle_exports(parse_parity_spec(ORACLE_SPEC))
    for view, stored in zip(exports, _rows(kit, ORACLE_CASES), strict=True):
        assert view.export == stored["input"], stored["index"]


def test_fresh_synthetic_exports_against_scubagear(kit):
    cases = _rows(kit, ORACLE_CASES)
    divergences = json.loads(kit[DIVERGENCES])["entries"]
    policies = sorted(rule_policies())
    assert [row["index"] for row in cases] == list(range(ORACLE_SPEC["count"]))
    decided = set()
    pairs = defaultdict(set)
    pass_on_fail = defaultdict(set)
    counts = Counter()
    for row in cases:
        actual = assess_export_in_memory(row["input"], policies=policies)
        assert set(actual) == set(policies)
        for policy, mine in actual.items():
            witness = (row["index"], policy)
            assert mine["reason_code"] not in {RULE_FAILURE_CODE, RULE_NOT_IMPLEMENTED_CODE}, (witness, mine)
            upstream = row["gold"].get(policy)
            if upstream is None:
                assert mine["verdict"] == "not_assessed", witness
                counts["withheld_without_upstream_row"] += 1
                continue
            assert upstream in CISA_DECIDED, (witness, upstream)
            decided.add(policy)
            pairs[policy].add((upstream, mine["verdict"]))
            if upstream == "fail" and mine["verdict"] in {"met", "not_applicable"}:
                pass_on_fail[policy].add(row["index"])
            category, divergence = classify(policy, upstream, mine["verdict"], mine["reason_code"], divergences)
            assert category in {"agree", "documented_divergence"}, (witness, upstream, mine, category, divergence)
            counts[category] += 1
    assert decided == set(policies)
    assert dict(pass_on_fail) == ACCEPTED_PASS_ON_FAIL
    assert {policy for policy in policies if ("fail", "not_met") not in pairs[policy]} == NO_TENANT_FAILS | {NEVER_DECIDED}
    assert {policy for policy in policies if ("pass", "met") not in pairs[policy]} == NO_TENANT_PASSES | {NEVER_DECIDED}
    assert counts["agree"] > 0 and counts["documented_divergence"] > 0
    print(f"Pinned ScubaGear replay: {len(cases)} tenants, {len(policies)} policies, {dict(sorted(counts.items()))}")


def test_policies_without_a_deciding_tenant_are_checked_on_rego_labelled_vectors(kit):
    """A rule that always answered met (or never did) must fail for these policies too."""
    never = {cell_entry(NEVER_DECIDED, cell, row_for(NEVER_DECIDED))["verdict"] for cell in cells_for(NEVER_DECIDED)}
    assert not never & {"met", "not_met"}
    shown = defaultdict(set)
    for filename in STAGED_VECTORS:
        for vector in _rows(kit, filename):
            # The v2 file has no gold_source: all its labels are Rego results (test_value_rules_oracle.py replays them).
            if (vector["policy"] in NO_TENANT_FAILS | NO_TENANT_PASSES
                    and vector.get("gold_source", "opa-replay") == "opa-replay"):
                shown[vector["policy"]].add(
                    (vector["gold_verdict"], assess(vector["policy"], vector["sections"])["verdict"]))
    assert {policy for policy in NO_TENANT_FAILS if ("not_met", "not_met") not in shown[policy]} == set()
    assert {policy for policy in NO_TENANT_PASSES if ("met", "met") not in shown[policy]} == set()
