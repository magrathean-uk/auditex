"""The M365 AAD parity sections: determinism, boundary reach, and lane B (our sample path against our export path).

Lane B writes one model two ways, replays the Graph-shaped sample through ``auditex run --offline`` and reads the
ScubaGear-shaped export, then compares the value-rule answer of every MS.AAD policy. A difference is explained only
when a section the policy reads was withheld on one side or the sample view could not write it; any other difference
is a harness or projection bug and fails the test.
"""
from __future__ import annotations

import copy
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
importlib.import_module("synth-tenants")
from synth_tenants.parity import m365_aad as aad  # noqa: E402
from synth_tenants.parity import model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

SPEC = json.loads((ROOT / "scripts/synth_tenants/specs/parity-small.json").read_text(encoding="utf-8"))["specs"][0]
TENANT = "11111111-1111-4111-8111-111111111111"


def _withheld(value) -> bool:
    return isinstance(value, dict) and value.get("collection_status") == "not_collected"


@pytest.fixture(scope="module")
def m365_pools() -> pools.Pools:
    return pools.load_pools("m365")


def _spec(**changes):
    return parse_parity_spec({**SPEC, **changes})


def _build(spec, index, m365_pools):
    model.load_builders()
    return model.build_model(spec, index, m365_pools)


def _answer(row: dict) -> tuple:
    precheck = row.get("rule_precheck") or {}
    met = next((c.get("value") for c in row.get("claims", []) if c.get("id") == "requirement_met"), None)
    return precheck.get("cell"), precheck.get("reason_code"), met


def _lane_b(tmp_path: Path, sections: dict) -> tuple[dict, dict, set[str], dict]:
    """Per policy answers of both paths, the sections explaining a difference, and the replayed run's validation."""
    from auditex import rule_assessment, scuba_projection, scubagear_export
    from azure_tenant_audit import cli
    from azure_tenant_audit.scuba_assessment import policy_catalogue

    catalogue = policy_catalogue()["policies"]
    policies = sorted(p for p in catalogue if p.startswith("MS.AAD"))
    sample = json.loads((ROOT / "examples/demo_tenant/demo_tenant.json").read_text(encoding="utf-8"))
    for collector, operations in aad.sample_fragment(sections).items():
        sample.setdefault(collector, {}).update(copy.deepcopy(operations))
    export = {**aad.export_fragment(sections), "scuba_config": {"M365Environment": "commercial"},
              "tenant_id": TENANT, "tenant_details": {"TenantId": TENANT}}
    (tmp_path / "sample.json").write_text(json.dumps(sample), encoding="utf-8")
    (tmp_path / "export.json").write_text(json.dumps(export), encoding="utf-8")
    assert cli.main(["--offline", "--as-of", SPEC["as_of"], "--sample", str(tmp_path / "sample.json"),
                     "--tenant-name", "t", "--run-name", "r", "--out", str(tmp_path / "runs")]) in (0, 1)
    run = tmp_path / "runs" / "t-r"
    ours = {r["policy_id"]: _answer(r) for r in rule_assessment.assess_run(run, policies=policies)["policies"]}
    theirs = {r["policy_id"]: _answer(r) for r in rule_assessment.assess_scubagear_export(
        tmp_path / "export.json", tmp_path / "out", policies=policies)["policies"]}
    sample_side = scuba_projection.project_run(run).rule_sections
    export_side, _ = scubagear_export.project_export(scubagear_export.load_export(tmp_path / "export.json"), catalogue)
    explaining = set(aad.view_gaps(sections))
    for name in aad.SECTIONS:
        if _withheld(sample_side.get(name)) != _withheld(export_side.rule_sections.get(name)):
            explaining.add(name)
    reads = {p: set(catalogue[p]["sections"]) for p in policies}
    unexplained = {p: (ours[p], theirs[p]) for p in policies if ours[p] != theirs[p] and not reads[p] & explaining}
    validation = json.loads((run / "validation.json").read_text(encoding="utf-8"))
    projected = {n for n, row in export_side.report["sections"].items() if row["status"] == "projected"}
    return ours, theirs, explaining, {"unexplained": unexplained, "valid": validation["valid"], "projected": projected}


def test_models_are_byte_identical_and_cover_every_aad_section(m365_pools) -> None:
    spec = _spec()
    first = [_build(spec, i, m365_pools).line() for i in range(12)]
    assert first == [_build(spec, i, m365_pools).line() for i in range(12)]
    assert len(set(first)) == 12
    for line in first:
        assert set(aad.SECTIONS) <= set(json.loads(line)["sections"])


def test_the_boundary_mutators_and_pools_reach_the_aad_sections(m365_pools) -> None:
    spec = _spec(count=200)
    seen = set()
    origins = set()
    for i in range(200):
        for draw in _build(spec, i, m365_pools).draws:
            origins.add(draw["origin"])
            if draw["origin"] == "boundary" and draw["section"] in aad.SECTIONS:
                seen.add(draw["mutator"])
    assert origins == {"pool", "boundary"}
    assert len(seen) >= 6, seen


def test_clean_tenants_draw_no_boundary_values(m365_pools) -> None:
    spec = _spec()
    clean = [i for i in range(spec.count) if spec.is_clean(i)]
    assert clean and all(
        d["origin"] == "pool" for i in clean[:10] for d in _build(spec, i, m365_pools).draws)


def test_default_tenants_agree_on_all_31_policies_and_are_decided(tmp_path: Path, m365_pools) -> None:
    spec = _spec(mix={"pool": 0.0, "default": 1.0, "boundary": 0.0})
    cells = set()
    for index in range(3):
        sections = _build(spec, index, m365_pools).sections
        assert aad.view_gaps(sections) == []
        directory = tmp_path / str(index)
        directory.mkdir()
        ours, theirs, _, result = _lane_b(directory, sections)
        assert result["valid"] is True
        assert {"authorization_policies", "privileged_users", "service_plans"} <= result["projected"]  # pack shape digests
        assert len(ours) == 31 and ours == theirs
        cells |= {answer[0] for answer in ours.values()}
    assert {"met_policy_clean", "no_policy_meets", "all_clear", "role_flagged"} <= cells


def test_clean_small_spec_tenants_replay_and_every_difference_is_explained(tmp_path: Path, m365_pools) -> None:
    spec = _spec()
    clean = [i for i in range(spec.count) if spec.is_clean(i)][:3]
    for index in clean:
        directory = tmp_path / str(index)
        directory.mkdir()
        _, _, _, result = _lane_b(directory, _build(spec, index, m365_pools).sections)
        assert result["valid"] is True
        assert result["unexplained"] == {}, (index, result["unexplained"])


def test_clean_sections_hold_only_graph_role_rules_users_and_guest_roles() -> None:
    from synth_tenants.parity import m365_aad as aad
    from synth_tenants.parity import model as pmodel
    from synth_tenants.parity.pools import load_pools
    from synth_tenants.spec import parse_parity_spec
    spec = parse_parity_spec({"family": "parity", "seed": 9, "provider": "m365", "count": 30, "as_of": "2026-11-25",
                              "mix": {"pool": 0.5, "default": 0.5, "boundary": 0.0}})
    pools = load_pools("m365")
    full = 0
    for index in range(spec.count):
        sections = pmodel.build_model(spec, index, pools).sections
        for row in sections["privileged_roles"]:
            ids = [rule["Id"] for rule in row["Rules"]]
            assert set(ids) <= aad.GRAPH_RULE_IDS and len(ids) == len(set(ids))
            full += any(i.startswith("Enablement_") for i in ids)
        for user in sections["privileged_users"].values():
            assert isinstance(user["DisplayName"], str) and "OnPremisesImmutableId" in user
        assert sections["authorization_policies"][0]["GuestUserRoleId"] in aad.GUEST_ROLES or any(
            d["path"].endswith("GuestUserRoleId") for d in pmodel.build_model(spec, index, pools).draws)
    assert full  # some tenants carry the whole rule set ScubaGear exports
