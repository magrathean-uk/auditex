"""The parity sweep machine: judge, cluster, minimise, summarise. Fakes stand in for the tenant sections and for upstream, so
the planted-fault and crash tests need no OPA; the gated tests run the real backends when the pinned tools are given."""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sweep = importlib.import_module("scuba_parity.sweep")
compare = importlib.import_module("scuba_parity.compare")
cluster = importlib.import_module("scuba_parity.cluster")
minimise = importlib.import_module("scuba_parity.minimise")
summary = importlib.import_module("scuba_parity.summary")
coverage = importlib.import_module("scuba_parity.coverage")
from synth_tenants.parity import model as pmodel  # noqa: E402
from synth_tenants.parity.pools import load_pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

_cli = importlib.util.spec_from_file_location("scuba_parity_sweep_cli", ROOT / "scripts" / "scuba-parity-sweep.py")
cli = importlib.util.module_from_spec(_cli)
sys.modules["scuba_parity_sweep_cli"] = cli
_cli.loader.exec_module(cli)

P1, P2 = "GWS.TOY.1.1v1", "GWS.TOY.2.1v1"
RAW = {"family": "parity", "seed": 77, "provider": "gws", "count": 60, "as_of": "2026-11-25", "users": [10, 20]}
SPEC = parse_parity_spec(RAW)
POOLS = load_pools("gws")


def _registry() -> pmodel.Registry:
    """Three toy sections: alpha drives P1, beta drives P2, gamma drives nothing."""
    registry = pmodel.Registry()
    registry.register("gws", "alpha", lambda ctx: {"mode": ctx.rng.choice(["strict", "loose"]),
                                                   "size": ctx.rng.randint(0, 10),
                                                   "tags": [ctx.rng.randint(0, 9) for _ in range(4)]}, order=0)
    registry.register("gws", "beta", lambda ctx: {"size": ctx.rng.randint(0, 10), "note": "n"}, order=1)
    registry.register("gws", "gamma", lambda ctx: {"unused": ctx.rng.randint(0, 99)}, order=2)
    return registry


def _truth(sections: dict) -> dict[str, str]:
    return {P1: "met" if sections["alpha"]["mode"] == "strict" else "not_met",
            P2: "met" if sections.get("beta", {}).get("size", 0) > 5 else "not_met"}


def _theirs(sections: dict) -> dict:
    cls = {"met": ("Pass", "pass"), "not_met": ("Fail", "fail")}
    return {p: sweep.Theirs(*cls[v], "tmpl") for p, v in _truth(sections).items()}


def _backends(ours=None, upstream=None, other=None, render=None) -> sweep.Backends:
    def default_ours(model, views):
        return {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}

    def default_upstream(batch):
        return [_theirs(v.export) for v in batch]

    return sweep.Backends("gws", (P1, P2), render or (lambda m: sweep.Views(sample={"s": 1}, export=m.sections)),
                          ours or default_ours, upstream or default_upstream, other, needs="sample")


def _run(backends, registry=None, **options):
    return sweep.run_indexes(SPEC, range(SPEC.count), backends, entries=[], pools=POOLS,
                             registry=registry or _registry(), **options)


def test_clean_toy_world_agrees_everywhere() -> None:
    aggregate, rows, _ = _run(_backends())
    assert rows == [] and aggregate["rendered"] == 60 and aggregate["harness"] == 0
    assert summary.summarise({"gws": aggregate}, pins={}, specs={})["providers"]["gws"]["headline"]["agreement"] == 1.0


def test_planted_rule_change_is_caught_clustered_and_minimised() -> None:
    def planted(model, views):
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        alpha = model.sections["alpha"]
        if alpha["mode"] == "strict" and alpha["size"] > 7:  # the planted rule change
            out[P1] = {"verdict": "not_met", "reason_code": "planted_flip"}
        return out

    registry = _registry()
    backends = _backends(ours=planted)
    _, rows, _ = _run(backends, registry)
    assert rows and {r["category"] for r in rows} == {"disagreement"} and {r["policy"] for r in rows} == {P1}
    clusters = cluster.cluster(rows)
    assert len(clusters) == 1 and clusters[0]["signature"]["cell"] == "not_met/planted_flip"
    assert clusters[0]["count"] == len(rows) == clusters[0]["tenants"]
    result = sweep.minimise_cluster(clusters[0], SPEC, backends, pools=POOLS, registry=registry)
    assert result["reproduces"] and list(result["sections"]) == ["alpha"]
    assert set(result["sections"]["alpha"]) == {"mode", "size"}
    assert result["removed"]["beta"] == "section" and result["removed"]["alpha"] == 1
    assert result["evidence"]["ours"]["cell"] == "not_met/planted_flip" and result["evidence"]["upstream"]["class"] == "pass"


def test_crashes_become_harness_rows_and_never_abort() -> None:
    def render(model):
        if model.index == 3:
            raise KeyError("gws_directory")  # a renderer indexing a section the tenant lacks
        return sweep.Views(sample={"s": 1}, export=model.sections)

    def ours(model, views):
        if model.index == 5:
            raise ValueError("remote_domains.detail")  # an engine crash on a boundary tenant
        return {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}

    def upstream(batch):
        if any(v.export["alpha"]["size"] == 4 and v.export["beta"]["size"] == 4 for v in batch):
            raise RuntimeError("opa exploded")  # the whole batch fails; bisection finds the tenant
        return [_theirs(v.export) for v in batch]

    def other(model, views):
        if model.index == 9:
            raise RuntimeError("replay failed")
        return {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}

    aggregate, rows, _ = _run(_backends(ours=ours, upstream=upstream, render=render, other=other), batch=25)
    stages = sorted((r["stage"], r["index"]) for r in rows if r["kind"] == "harness")
    assert ("render", 3) in stages and ("ours", 5) in stages and ("lane_b", 9) in stages
    broken = [i for i in range(60) if (lambda m: m["alpha"]["size"] == 4 and m["beta"]["size"] == 4)(
        pmodel.build_model(SPEC, i, POOLS, _registry()).sections)]
    assert [i for stage, i in stages if stage == "upstream"] == [i for i in broken if i not in (3, 5)]
    assert aggregate["harness"] == len(stages) and aggregate["rendered"] == 60 - len(
        [1 for stage, i in stages if stage in ("render", "ours", "upstream")])
    assert {c["signature"]["lane"] for c in cluster.cluster(rows)} == {"harness"}


def test_lane_b_difference_is_a_row_with_both_cells() -> None:
    def other(model, views):
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        if model.index % 10 == 0:
            out[P2] = {"verdict": "not_assessed", "reason_code": "other_path"}
        return out

    aggregate, rows, _ = _run(_backends(other=other))
    lane_b = [r for r in rows if r["kind"] == "lane_b"]
    assert len(lane_b) == 6 and aggregate["lane_b_differences"] == 6 and aggregate["lane_b_checked"] == 60
    assert lane_b[0]["other_cell"] == "not_assessed/other_path" and lane_b[0]["cell"].endswith("/toy")
    only_tenth, _, _ = _run(_backends(other=other), other_every=10)
    assert only_tenth["lane_b_checked"] == 6


def test_shards_partition_and_summaries_are_identical(tmp_path) -> None:
    def planted(model, views):
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        if model.sections["beta"]["size"] == 10:
            out[P2] = {"verdict": "not_assessed", "reason_code": "planted"}
        return out

    backends = _backends(ours=planted)
    registry = _registry()
    whole = sweep.run_shard(SPEC, 0, 1, backends, tmp_path / "one", entries=[], pools=POOLS, registry=registry)
    parts = [sweep.run_shard(SPEC, i, 3, backends, tmp_path / f"s{i}", entries=[], pools=POOLS, registry=registry)
             for i in range(3)]
    merged = summary.merge_aggregates(parts)
    assert merged == summary.merge_aggregates([whole]) == whole
    rows = [line for i in range(3) for line in (tmp_path / f"s{i}" / "rows.jsonl").read_text().splitlines()]
    assert rows == (tmp_path / "one" / "rows.jsonl").read_text().splitlines()
    first = summary.summarise({"gws": merged}, pins={"x": "1"}, specs={})
    again = summary.summarise({"gws": summary.merge_aggregates(list(reversed(parts)))}, pins={"x": "1"}, specs={})
    assert summary.digest(first) == summary.digest(again) and summary.render_markdown(first) == summary.render_markdown(again)


def test_report_command_writes_the_documents(tmp_path, monkeypatch) -> None:
    def planted(model, views):
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        if model.sections["beta"]["size"] == 10:
            out[P2] = {"verdict": "not_assessed", "reason_code": "planted"}
        return out

    registry = _registry()
    for i in range(2):
        sweep.run_shard(SPEC, i, 2, _backends(ours=planted), tmp_path / "gws" / f"shard-{i}-of-2", entries=[],
                        pools=POOLS, registry=registry)
    (tmp_path / "run-gws.json").write_text(json.dumps({"spec": RAW, "pins": {}, "pool_id": POOLS.digest(),
                                                       "builders": []}))
    assert cli.main(["report", "--out", str(tmp_path)]) == 0
    document = json.loads((tmp_path / "summary.json").read_text())
    block = document["providers"]["gws"]
    assert block["tenants"] == 60 and block["publishable"] is False and block["headline"]["open"] > 0
    assert json.loads((tmp_path / "clusters.json").read_text())[0]["signature"]["cisa"] in {"pass", "fail"}
    assert "gws" in json.loads((tmp_path / "coverage.json").read_text())["cells"]
    assert (tmp_path / "summary.md").read_text().startswith("# SCuBA parity sweep")
    assert cli.main(["report", "--out", str(tmp_path), "--strict"]) == 1


def test_documented_kinds_split_and_not_expressible_leaves_the_denominator() -> None:
    entries = [{"policy_id": P1, "id": "D2000", "cite": "gws-design D2000", "cisa": ["pass"], "auditex": ["not_met"],
                "kind": "not_expressible"},
               {"policy_id": P2, "id": "D2001", "cite": "gws-design D2001", "cisa": ["pass"], "auditex": ["not_met"]}]
    compare.validate_divergence_entries(entries, {"gws-design": "x"})
    assert compare.divergence_kinds(entries) == {"D2000": "not_expressible", "D2001": "intended"}
    model = pmodel.TenantModel(1, 0, "gws", "2026-11-25", 10, "p")
    backends = _backends()
    aggregate = summary.new_aggregate()
    ours = {P1: {"verdict": "not_met", "reason_code": "toy"}, P2: {"verdict": "not_met", "reason_code": "toy"}}
    theirs = {p: sweep.Theirs("Pass", "pass", "t") for p in (P1, P2)}
    rows = sweep.judge(model, backends, ours, theirs, entries, compare.divergence_kinds(entries), aggregate)
    assert [r["category"] for r in rows] == ["documented_divergence"] * 2
    block = summary.summarise({"gws": aggregate}, pins={}, specs={})["providers"]["gws"]
    assert block["documented_by_kind"] == {"intended": 1, "not_expressible": 1}
    assert block["headline"]["scored"] == 1 and block["headline"]["open"] == 0 and block["headline"]["agreement"] == 0.0
    for bad in ({**entries[0], "kind": "wrong"}, {**entries[0], "id": "D20000", "cite": "gws-design D20000"}):
        with pytest.raises(ValueError):
            compare.validate_divergence_entries([bad], {"gws-design": "x"})


def test_manual_and_neither_decided_are_counted_not_scored() -> None:
    model = pmodel.TenantModel(1, 0, "gws", "2026-11-25", 10, "p")
    aggregate = summary.new_aggregate()
    ours = {P1: {"verdict": "met", "reason_code": "toy"}, P2: {"verdict": "not_assessed", "reason_code": "toy"}}
    theirs = {P1: sweep.Theirs("N/A", "manual", "t"), P2: sweep.Theirs("Error", "error", "t"),
              "GWS.TOY.9.1v1": sweep.Theirs("N/A", "manual", "t")}  # an upstream-only manual control
    assert sweep.judge(model, _backends(), ours, theirs, [], {}, aggregate) == []
    block = summary.summarise({"gws": aggregate}, pins={}, specs={})["providers"]["gws"]
    assert block["headline"] == {"judgements": 3, "scored": 0, "agree": 0, "agreement": None, "open": 0}
    assert block["manual_policies"] == [P1, "GWS.TOY.9.1v1"]
    theirs["GWS.TOY.9.2v1"] = sweep.Theirs("Pass", "pass", "t")  # an upstream-only decided control is open
    assert [r["category"] for r in sweep.judge(model, _backends(), ours, theirs, [], {}, aggregate)] == ["cisa_only"]


def test_ddmin_finds_the_one_needed_section_and_field() -> None:
    sections = {"a": {"x": 1, "y": 2, "z": 3}, "b": [1, 2, 3, 4, 5, 6], "c": {"k": 1}}

    def reproduces(candidate):
        return candidate["a"]["y"] == 2 and 4 in candidate["b"]

    result = minimise.minimise_sections(sections, reproduces)
    assert result["sections"] == {"a": {"y": 2}, "b": [4]} and result["removed"] == {"c": "section", "a": 2, "b": 5}
    assert minimise.minimise_sections(sections, lambda c: False)["reproduces"] is False
    assert minimise.minimise_sections(sections, reproduces, tests=3)["exhausted"] is True


def test_cluster_ids_are_stable_and_error_numbers_are_normalised() -> None:
    rows = [{"kind": "harness", "provider": "m365", "seed": 1, "index": i, "stage": "ours",
             "error": f"ValueError: row {i} at remote_domains.detail @ x.py:{i}"} for i in (7, 3, 9)]
    first, second = cluster.cluster(rows), cluster.cluster(list(reversed(rows)))
    assert first == second and len(first) == 1 and first[0]["count"] == 3
    assert [e["index"] for e in first[0]["examples"]] == [3, 7, 9]
    assert cluster.cluster_id(first[0]["signature"]) == first[0]["id"]


def test_rego_rows_map_to_theirs_and_templates_ignore_tenant_text() -> None:
    rows = [{"PolicyId": "GWS.A.1.1v1", "Criticality": "Shall", "RequirementMet": True, "ReportDetails": "ok"},
            {"PolicyId": "GWS.A.1.2v1", "Criticality": "Should", "RequirementMet": False, "ReportDetails": "x"},
            {"PolicyId": "GWS.A.1.3v1", "Criticality": "Shall", "RequirementMet": 1, "ReportDetails": "x"},
            {"PolicyId": "GWS.A.1.4v1", "Criticality": "Shall", "RequirementMet": True, "ReportDetails": "a"},
            {"PolicyId": "GWS.A.1.4v1", "Criticality": "Shall", "RequirementMet": False, "ReportDetails": "b"}]
    got = sweep.theirs_from_rows(rows, "gws")
    assert [(p, t.result, t.klass) for p, t in got.items()] == [
        ("GWS.A.1.1v1", "Pass", "pass"), ("GWS.A.1.2v1", "Warning", "fail"), ("GWS.A.1.3v1", "Error", "error"),
        ("GWS.A.1.4v1", "conflicting rows", "conflicting_rows")]
    one = sweep.template_hash('2 policies found: <a href="x">Alpha</a>, "Beta"')
    assert one == sweep.template_hash('9 policies found: Gamma') and one != sweep.template_hash("none found")


def test_coverage_lists_unhit_thin_and_off_catalogue_cells() -> None:
    cells = {"P": {"met/a": {"pass": {"agree": 60}}, "not_met/b": {"fail": {"agree": 3}}, "met/odd": {"pass": {"agree": 1}}}}
    result = coverage.cell_coverage(cells, {"P": {"met/a", "not_met/b", "met/never"}}, ["P|met/never"])
    assert result["cells_unhit"] == [] and result["cells_unreachable"] == ["P|met/never"]
    assert result["cells_thin"] == [{"cell": "P|not_met/b", "hits": 3}] and result["cells_hit"] == 2
    assert result["cells_off_catalogue"] == [{"cell": "P|met/odd", "hits": 1}]
    assert coverage.pass2_boosts({"cells_unhit": ["P|x/y"], "cells_thin": []}, {"P": ["s1", "s2"]}) == [
        {"section": "s1", "path": "", "mix": [0.2, 0.2, 0.6], "mutators": []},
        {"section": "s2", "path": "", "mix": [0.2, 0.2, 0.6], "mutators": []}]
    assert set(coverage.catalogue_cells("gws")) and set(coverage.catalogue_cells("m365"))


def test_parser_refuses_abbreviations_and_modules_import_no_network_code(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["run", "--spe", "x", "--provider", "gws", "--out", "y"])
    assert "required: --spec" in capsys.readouterr().err  # --spe is not taken for --spec
    names = ("sweep", "cluster", "minimise", "coverage", "summary", "compare")
    for name in names:
        text = (ROOT / "scripts" / "scuba_parity" / f"{name}.py").read_text()
        for needle in ("import socket", "requests", "urllib", "msgraph", "googleapiclient", "tenant_bootstrap"):
            assert needle not in text, (name, needle)
    assert "tenant_bootstrap" not in (ROOT / "scripts" / "scuba-parity-sweep.py").read_text()


def test_the_parity_tool_still_reads_the_shared_module() -> None:
    spec = importlib.util.spec_from_file_location("scuba_parity_tool_h3", ROOT / "scripts" / "scuba-parity.py")
    tool = importlib.util.module_from_spec(spec)
    sys.modules["scuba_parity_tool_h3"] = tool
    spec.loader.exec_module(tool)
    assert tool.categorise is compare.categorise and tool.CATEGORIES is compare.CATEGORIES
    assert all("kind" not in entry for entry in tool.load_divergences())  # the existing entries default to intended


# --- gated: the real backends --------------------------------------------------------------------------------


def _env(name: str) -> Path:
    value = os.getenv(name)
    if not value or not Path(value).exists():
        pytest.skip(f"set {name}")
    return Path(value)


def test_real_m365_upstream_classes_equal_the_reporter_results() -> None:
    opa, gear = _env("AUDITEX_TEST_OPA"), _env("AUDITEX_TEST_SCUBAGEAR")
    fixtures = ROOT / "tests" / "fixtures" / "scubagear-export"
    export = json.loads((fixtures / "mocktenant-provider-export.json").read_text())
    call = sweep.m365_upstream(opa, gear)
    answers = call([sweep.Views(export=export), sweep.Views(export=export)])
    assert answers[0] == answers[1]
    from azure_tenant_audit.scuba_assessment import policy_catalogue
    assert len(answers[0]) >= 80 and set(answers[0]) & set(policy_catalogue()["policies"])  # the mock export is sparse
    assert {t.result for t in answers[0].values()} <= set(compare.CISA_RESULTS) | {"conflicting rows"}
    coverage_result = coverage.rego_coverage(opa, "aad", [sweep.scubagear_rego(gear) / "AADConfig.rego",
                                                         sweep.scubagear_rego(gear) / "Utils"], [export])
    assert 0 < coverage_result["covered"] <= coverage_result["total"] and "AADConfig.rego" in coverage_result["files"]


def test_real_gws_upstream_judges_the_sample_and_isolates_a_driver_crash() -> None:
    opa, gog, venv = _env("AUDITEX_TEST_OPA"), _env("AUDITEX_TEST_SCUBAGOGGLES"), _env("AUDITEX_TEST_SCUBAGOGGLES_VENV")
    sample = json.loads((ROOT / "examples" / "google_workspace_sample.json").read_text())
    for row in sample["google_policies"]["policySettings"]["value"]:  # Google always names an address list
        for entry in row["setting"]["value"].get("emailAddressList", ()):
            entry.setdefault("name", "Sample list")
    call = sweep.gws_upstream(opa, gog, venv)
    broken = {"google_directory": {}}  # no directory at all: upstream cannot build the tenant
    answers = sweep.bisect(call, [sweep.Views(sample=sample), sweep.Views(sample=broken), sweep.Views(sample=sample)])
    assert isinstance(answers[0], dict) and len(answers[0]) >= 138 and answers[0] == answers[2]
    assert isinstance(answers[1], (dict, sweep.Failure))  # either judged as empty or a stated failure, never an abort
    from scuba_parity import goggles_driver
    provider = goggles_driver.run_provider(sample, checkout=gog, python=goggles_driver.venv_python(venv))
    rego = gog / "scubagoggles" / "rego"
    chat = coverage.rego_coverage(opa, "chat", [rego / "Chat.rego", rego / "Utils.rego"], [provider])
    assert 0 < chat["files"]["Chat.rego"]["covered"] < chat["files"]["Chat.rego"]["total"]  # both halves are read
