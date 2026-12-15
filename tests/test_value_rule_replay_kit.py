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
from azure_tenant_audit.value_rules.catalogue import cells_for, row_for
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
    verify,
)

pytestmark = pytest.mark.value_rule_acceptance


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


def test_fresh_synthetic_exports_against_scubagear(kit):
    cases = _rows(kit, ORACLE_CASES)
    divergences = json.loads(kit[DIVERGENCES])["entries"]
    policies = sorted(rule_policies())
    assert [row["index"] for row in cases] == list(range(ORACLE_SPEC["count"]))
    decided = set()
    suite_outcomes = defaultdict(set)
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
            suite_outcomes[policy.split(".")[1]].add(upstream)
            category, divergence = classify(policy, upstream, mine["verdict"], mine["reason_code"], divergences)
            assert category in {"agree", "documented_divergence"}, (witness, upstream, mine, category, divergence)
            counts[category] += 1
    assert decided == set(policies)
    assert len(suite_outcomes) == 7 and all(outcomes == {"pass", "fail"} for outcomes in suite_outcomes.values())
    assert counts["agree"] > 0 and counts["documented_divergence"] > 0
    print(f"Pinned ScubaGear replay: {len(cases)} tenants, {len(policies)} policies, {dict(sorted(counts.items()))}")
