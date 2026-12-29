"""The parity sweep machine: judge, cluster, minimise, summarise. Fakes stand in for the tenant sections and for upstream, so
the planted-fault and crash tests need no OPA; the gated tests run the real backends when the pinned tools are given."""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import random
import sys
import weakref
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


def _entry(policy: str, did: str, cisa: list[str], auditex: list[str], **extra) -> dict:
    return {"policy_id": policy, "id": did, "cite": f"toy {did}", "cisa": cisa, "auditex": auditex, **extra}


def test_the_divergence_index_gives_the_answers_of_the_full_list(monkeypatch) -> None:
    def ours(model, views):  # P1 is always the opposite of upstream; P2 differs on small tenants only
        truth = _truth(model.sections)
        flip = {"met": "not_met", "not_met": "met"}
        return {P1: {"verdict": flip[truth[P1]], "reason_code": "toy"},
                P2: {"verdict": flip[truth[P2]] if model.sections["beta"]["size"] < 3 else truth[P2], "reason_code": "toy"}}

    entries = [
        _entry("GWS.TOY.9.1v1", "D9", ["pass", "fail"], ["met", "not_met"]),  # another policy
        _entry(P1, "D12", ["pass"], ["not_met"], kind="upstream_bug"),  # overlaps D3 and sorts after it
        _entry(P1, "D3", ["pass"], ["not_met"], reason_codes=["toy"]),
        _entry(P1, "D4", ["pass"], ["not_met"], reason_codes=["other"]),
        _entry(P1, "D5", ["fail"], ["met"], condition="null_power_bi_denial_reason"),  # holds on some tenants
    ]  # P2 has no entry
    monkeypatch.setattr(sweep.conditions, "holds", lambda name, policy, sections, export: sections["alpha"]["size"] > 5)
    seen: list[set[str]] = []
    classify = compare.classify

    def watched(policy, cisa, auditex, reason, given, *args, **kwargs):
        seen.append({entry["policy_id"] for entry in given} - {policy})
        return classify(policy, cisa, auditex, reason, given, *args, **kwargs)

    def run():
        aggregate, rows, _ = sweep.run_indexes(SPEC, range(SPEC.count), _backends(ours=ours), entries=entries,
                                               pools=POOLS, registry=_registry())
        return aggregate, rows

    monkeypatch.setattr(compare, "classify", watched)
    aggregate, rows = run()
    assert len(seen) == 2 * SPEC.count and not any(seen)  # no judgement is handed another policy's entries

    class FullList(dict):
        def get(self, key, default=None):
            return entries

    monkeypatch.setattr(compare, "divergences_by_policy", lambda given: FullList())
    assert run() == (aggregate, rows)

    sections = [pmodel.build_model(SPEC, index, POOLS, _registry()).sections for index in range(SPEC.count)]
    strict = sum(s["alpha"]["mode"] == "strict" for s in sections)
    held = sum(s["alpha"]["mode"] == "loose" and s["alpha"]["size"] > 5 for s in sections)
    small = sum(s["beta"]["size"] < 3 for s in sections)
    found = [(r["policy"], r["category"], tuple(r["divergences"])) for r in rows]
    assert {key: found.count(key) for key in found} == {
        (P1, "documented_divergence", ("D3", "D12")): strict, (P1, "documented_divergence", ("D5",)): held,
        (P1, "disagreement", ()): SPEC.count - strict - held, (P2, "disagreement", ()): small}
    assert 0 < held < SPEC.count - strict and strict and small


def _judgement(index: int, cell: str, category: str = "disagreement", divergences: tuple[str, ...] = ()) -> dict:
    return {"kind": "judgement", "provider": "gws", "seed": 77, "index": index, "policy": P1, "category": category,
            "divergences": list(divergences), "divergence_kinds": {d: "upstream_bug" for d in divergences}, "cell": cell,
            "cited": ["alpha"], "theirs": {"result": "Pass", "class": "pass", "template": "tmpl"}}


def test_streamed_shards_cluster_as_the_same_rows_in_memory(tmp_path) -> None:
    rows = [_judgement(index, "not_met/toy") for index in range(40)]
    rows += [_judgement(index, "not_met/known", "documented_divergence", ("D3", "D12")) for index in range(0, 40, 2)]
    rows += [_judgement(index, "met/toy") for index in range(20, 40)]
    rows += [{"kind": "harness", "provider": "gws", "seed": 77, "index": index, "stage": "render", "error": f"E: {index}"}
             for index in (31, 8, 8)]  # two rows of one tenant: one example
    expected = cluster.cluster(rows)
    assert [(c["count"], c["tenants"]) for c in expected] == [(40, 40), (20, 20), (20, 20), (3, 2)]
    assert expected[-1]["examples"] == [{"seed": 77, "index": 8}, {"seed": 77, "index": 31}]
    assert [e["index"] for e in expected[0]["examples"]] == [0, 1, 2, 3, 4]
    for seed in range(4):
        shuffled = random.Random(seed).sample(rows, len(rows))
        parts = [shuffled[:7], [], shuffled[7:50], shuffled[50:]]
        for shard, part in enumerate(parts):
            directory = tmp_path / str(seed) / f"shard-{shard}-of-{len(parts)}"
            directory.mkdir(parents=True)
            (directory / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in part), encoding="utf-8")
        assert list(cli._rows(tmp_path / str(seed))) == shuffled
        assert cluster.cluster(cli._rows(tmp_path / str(seed))) == expected


def test_report_rows_are_read_one_at_a_time_and_not_kept(tmp_path) -> None:
    (tmp_path / "shard-0-of-1").mkdir()
    (tmp_path / "shard-0-of-1" / "rows.jsonl").write_text('{"n": 1}\n\n{"n": 2}\nnot json\n', encoding="utf-8")
    stream = cli._rows(tmp_path)
    assert [next(stream), next(stream)] == [{"n": 1}, {"n": 2}]  # read before the broken line is reached
    with pytest.raises(ValueError):
        next(stream)

    class Row(dict):  # a plain dict takes no weak reference
        __hash__ = object.__hash__

    alive: weakref.WeakSet = weakref.WeakSet()
    most = 0

    def rows():
        nonlocal most
        for index in range(200):
            row = Row(_judgement(index, "not_met/toy"))
            alive.add(row)
            most = max(most, len(alive))
            yield row

    assert cluster.cluster(rows())[0]["tenants"] == 200
    assert most <= 2  # the row in hand and the one before it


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
    _header(tmp_path)
    assert cli.main(["report", "--out", str(tmp_path)]) == 0
    document = json.loads((tmp_path / "summary.json").read_text())
    block = document["providers"]["gws"]
    assert block["tenants"] == 60 and block["publishable"] is False and block["headline"]["open"] > 0
    assert json.loads((tmp_path / "clusters.json").read_text())[0]["signature"]["cisa"] in {"pass", "fail"}
    assert "gws" in json.loads((tmp_path / "coverage.json").read_text())["cells"]
    assert (tmp_path / "summary.md").read_text().startswith("# SCuBA parity sweep")
    assert cli.main(["report", "--out", str(tmp_path), "--strict"]) == 1


def _header(out: Path, provider: str = "gws", **changes) -> dict:
    """The run header a sweep of the toy spec writes, with the changes a test needs."""
    header = {"spec": {**RAW, "provider": provider}, "pins": cli.pins(), "pool_id": POOLS.digest(),
              "builders": pmodel.load_builders(), **changes}
    (out / f"run-{provider}.json").write_text(json.dumps(header), encoding="utf-8")
    return header


def _flipped(model, views) -> dict:
    """Our side, always the opposite of the toy truth on P1."""
    out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
    out[P1]["verdict"] = {"met": "not_met", "not_met": "met"}[out[P1]["verdict"]]
    return out


def _minimise_with(monkeypatch, registry: pmodel.Registry) -> None:
    """Let the report command regenerate the toy tenants."""
    minimise_cluster = sweep.minimise_cluster
    monkeypatch.setattr(sweep, "minimise_cluster",
                        lambda *args, **options: minimise_cluster(*args, registry=registry, **options))


def _report(out: Path, *options: str) -> dict:
    assert cli.main(["report", "--out", str(out), *options]) == 0
    return json.loads((out / "summary.json").read_text(encoding="utf-8"))


def test_a_report_names_the_pins_the_run_recorded(tmp_path, monkeypatch, capsys) -> None:
    """A run from before the upstream clock was pinned, on another ScubaGear: its report claimed today's of both."""
    registry, backends = _registry(), _backends(ours=_flipped)
    sweep.run_shard(SPEC, 0, 1, backends, tmp_path / "gws" / "shard-0-of-1", entries=[], pools=POOLS, registry=registry)
    monkeypatch.setattr(cli, "make_backends", lambda *args: backends)
    _minimise_with(monkeypatch, registry)
    monkeypatch.setattr(cli, "rego_lines", lambda *args: {"covered": 1, "total": 1, "percent": 100.0, "files": {}})
    _header(tmp_path)
    assert _report(tmp_path, "--minimise", "1", "--rego-coverage")["pins"] == cli.pins()
    assert len(list((tmp_path / "reproducers").iterdir())) == 1

    old = {name: value for name, value in cli.pins().items() if name != "upstream_clock"} | {"scubagear": "0ldc0mm1t"}
    _header(tmp_path, pins=old)
    assert _report(tmp_path)["pins"] == old
    text = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "scubagear 0ldc0mm1t" in text and "upstream_clock" not in text

    # Judging its tenants again would mix two runs: refused for each input that changed.
    for changes, name in (({"pins": old}, "pins"), ({"pool_id": "0" * 16}, "pools"), ({"builders": ["gws_old"]}, "builders")):
        _header(tmp_path, **changes)
        _report(tmp_path)
        for option in (["--minimise", "1"], ["--rego-coverage"]):
            capsys.readouterr()
            assert cli.main(["report", "--out", str(tmp_path), *option]) == 2
            assert f"the run recorded other {name};" in capsys.readouterr().err


def test_a_report_refuses_runs_with_different_pins(tmp_path, capsys) -> None:
    _header(tmp_path)
    _header(tmp_path, "m365", pins={**cli.pins(), "opa": "1.0.0"})
    assert cli.main(["report", "--out", str(tmp_path)]) == 2
    assert "different pins" in capsys.readouterr().err and not (tmp_path / "summary.json").exists()


def test_a_report_refused_for_one_provider_writes_nothing_for_the_other(tmp_path, monkeypatch, capsys) -> None:
    registry, backends = _registry(), _backends(ours=_flipped)
    for provider in ("gws", "m365"):
        sweep.run_shard(SPEC, 0, 1, backends, tmp_path / provider / "shard-0-of-1", entries=[], pools=POOLS, registry=registry)
    monkeypatch.setattr(cli, "make_backends", lambda *args: backends)
    _minimise_with(monkeypatch, registry)
    _header(tmp_path)
    _header(tmp_path, "m365", pool_id="0" * 16)
    before = sorted(p.name for p in tmp_path.iterdir())
    assert cli.main(["report", "--out", str(tmp_path), "--minimise", "1"]) == 2
    assert "m365: the run recorded other pools;" in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_a_sweep_refuses_a_driver_venv_without_a_finished_install(tmp_path, monkeypatch) -> None:
    from scuba_parity import goggles_driver, opa_batch
    monkeypatch.setattr(opa_batch, "require_pinned_opa", lambda opa: None)
    monkeypatch.setattr(sweep, "gws_upstream", lambda *args: "upstream")
    python = goggles_driver.venv_python(tmp_path)
    python.parent.mkdir(parents=True)
    python.write_text("", encoding="utf-8")

    def backends():
        return sweep.real_backends("gws", SPEC, opa=tmp_path, scubagoggles=tmp_path, goggles_venv=tmp_path)

    with pytest.raises(ValueError, match="not a finished install"):
        backends()
    (tmp_path / goggles_driver.INSTALLED).write_text(goggles_driver._requirements_digest(), encoding="ascii")
    assert backends().upstream == "upstream"


@pytest.mark.parametrize("changes", [
    {"pins": {}}, {"pins": None}, {"pins": {"opa": 1}}, {"pool_id": None}, {"pool_id": ""}, {"builders": None},
    {"spec": None}, {"spec": {**RAW, "provider": "m365"}}, {"spec": {**RAW, "count": "many"}}])
def test_a_report_refuses_a_header_that_does_not_say_what_the_run_used(tmp_path, capsys, changes) -> None:
    sweep.run_shard(SPEC, 0, 1, _backends(), tmp_path / "gws" / "shard-0-of-1", entries=[], pools=POOLS, registry=_registry())
    _header(tmp_path, **changes)
    assert cli.main(["report", "--out", str(tmp_path)]) == 2
    assert "run-gws.json is not a usable run header" in capsys.readouterr().err


def test_a_mixed_cluster_gets_a_reproducer_from_an_open_tenant(tmp_path, monkeypatch) -> None:
    """One signature, documented on the tenants in some state and open on the others: the open rows had no reproducer."""
    def entry(did: str, cisa: str, auditex: str, **extra) -> dict:
        return {"policy_id": P1, "id": did, "cite": f"toy {did}", "cisa": [cisa], "auditex": [auditex], **extra}

    entries = [entry("D1", "pass", "not_met", condition="clocks_differ"), entry("D2", "fail", "met")]
    registry, backends = _registry(), _backends(ours=_flipped)
    sections = [pmodel.build_model(SPEC, i, POOLS, registry).sections for i in range(SPEC.count)]
    strict = [i for i, held in enumerate(sections) if held["alpha"]["mode"] == "strict"]
    in_state = sections[strict[0]]["alpha"]["size"]  # the first tenant of the cluster is a documented one
    monkeypatch.setattr(sweep.conditions, "holds", lambda name, policy, held, export: held["alpha"].get("size") == in_state)
    opened = [i for i in strict if sections[i]["alpha"]["size"] != in_state]
    assert opened and len(opened) < len(strict)

    sweep.run_shard(SPEC, 0, 1, backends, tmp_path / "gws" / "shard-0-of-1", entries=entries, pools=POOLS, registry=registry)
    _header(tmp_path)
    monkeypatch.setattr(cli, "load_divergences", lambda: entries)
    monkeypatch.setattr(cli, "make_backends", lambda *args: backends)
    _minimise_with(monkeypatch, registry)
    _report(tmp_path, "--minimise", "5")
    found = {c["signature"]["cisa"]: c for c in json.loads((tmp_path / "clusters.json").read_text(encoding="utf-8"))}
    mixed, documented = found["pass"], found["fail"]
    assert mixed["categories"] == {"disagreement": len(opened), "documented_divergence": len(strict) - len(opened)}
    assert mixed["examples"][0]["index"] == strict[0]
    assert [e["index"] for e in mixed["open_examples"]] == opened[:cluster.EXAMPLES]
    assert set(documented["categories"]) == {"documented_divergence"}
    assert "open_examples" not in documented and "reproducer" not in documented
    result = json.loads((tmp_path / mixed["reproducer"]).read_text(encoding="utf-8"))
    assert result["reproduces"] and result["index"] == opened[0] and list(result["sections"]) == ["alpha"]
    # A documented tenant gives the same verdicts and is no reproducer of the open row.
    holds = sweep.reproducer_check(mixed["signature"], backends, entries)
    assert not holds(pmodel.build_model(SPEC, strict[0], POOLS, registry))
    assert holds(pmodel.build_model(SPEC, opened[0], POOLS, registry))


def test_a_reproducer_keeps_the_upstream_template() -> None:
    """Same verdicts with another upstream finding are another cluster, so the section behind the text has to stay."""
    def upstream(batch):
        return [{**_theirs(v.export), P1: sweep.Theirs("Fail" if v.export["alpha"]["mode"] == "loose" else "Pass",
                                                       "fail" if v.export["alpha"]["mode"] == "loose" else "pass",
                                                       "listed" if v.export.get("beta", {}).get("size", 0) > 5 else "none")}
                for v in batch]

    registry, backends = _registry(), _backends(ours=_flipped, upstream=upstream)
    _, rows, _ = _run(backends, registry)
    found = [c for c in cluster.cluster(rows) if c["signature"]["template"] == "listed"]
    assert len(found) == 2
    result = sweep.minimise_cluster(found[0], SPEC, backends, pools=POOLS, registry=registry)
    assert result["reproduces"] and set(result["sections"]) == {"alpha", "beta"}
    model = pmodel.build_model(SPEC, found[0]["examples"][0]["index"], POOLS, registry)
    holds = sweep.reproducer_check(found[0]["signature"], backends)
    assert holds(model)
    del model.sections["beta"]
    assert not holds(model)


def test_a_missing_upstream_row_is_reproduced_as_missing() -> None:
    def upstream(batch):
        out = [_theirs(v.export) for v in batch]
        for answers, views in zip(out, batch, strict=True):
            if views.export["alpha"]["size"] > 7:
                del answers[P1]  # upstream gave no row for the policy
        return out

    registry, backends = _registry(), _backends(upstream=upstream)
    _, rows, _ = _run(backends, registry)
    found = cluster.cluster(rows)
    assert found and {(c["signature"]["cisa"], c["signature"]["template"]) for c in found} == {("error", "-")}
    result = sweep.minimise_cluster(found[0], SPEC, backends, pools=POOLS, registry=registry)
    assert result["reproduces"] and set(result["sections"]) == {"alpha"} and result["evidence"]["upstream"] is None
    model = pmodel.build_model(SPEC, found[0]["examples"][0]["index"], POOLS, registry)

    def error_row(batch):
        return [{**_theirs(v.export), P1: sweep.Theirs("Error", "error", "tmpl")} for v in batch]

    def broken(batch):
        raise RuntimeError("opa exploded")

    assert sweep.reproducer_check(found[0]["signature"], backends)(model)
    for other in (None, error_row, broken):  # a real verdict, a real Error row, and no answer for the tenant at all
        assert not sweep.reproducer_check(found[0]["signature"], _backends(upstream=other))(model)


def test_a_control_only_upstream_answers_is_reproduced() -> None:
    extra = "GWS.TOY.9.1v1"

    def upstream(batch):
        return [{**_theirs(v.export), **({extra: sweep.Theirs("Fail", "fail", "t")} if v.export["alpha"]["size"] > 7 else {})}
                for v in batch]

    registry, backends = _registry(), _backends(upstream=upstream)
    _, rows, _ = _run(backends, registry)
    [item] = cluster.cluster(rows)
    assert item["signature"]["policy"] == extra and item["categories"] == {"cisa_only": len(rows)}
    assert sweep.minimise_cluster(item, SPEC, backends, pools=POOLS, registry=registry)["reproduces"]


def test_lane_b_rows_and_failures_are_reproduced() -> None:
    """A lane B failure needs the lane B stage, as a lane B difference does."""
    def other(model, views):
        if model.sections["alpha"]["size"] > 7:
            raise RuntimeError("replay failed")
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        if model.sections["alpha"]["size"] == 3:
            out[P2] = {"verdict": "not_assessed", "reason_code": "other_path"}
        return out

    registry, backends = _registry(), _backends(other=other)
    _, rows, _ = _run(backends, registry)
    found = cluster.cluster(rows)
    assert {c["signature"]["lane"] for c in found} == {"harness", "B"}
    for item in found:
        result = sweep.minimise_cluster(item, SPEC, backends, pools=POOLS, registry=registry)
        assert result["reproduces"] and "gamma" not in result["sections"], item["signature"]
        if item["signature"]["lane"] == "harness":
            assert item["signature"]["stage"] == "lane_b" and list(result["sections"]) == ["alpha"]


def test_a_lane_b_candidate_only_one_view_can_hold_is_no_reproducer() -> None:
    def other(model, views):
        return {p: {"verdict": "not_assessed", "reason_code": "other_path"} for p in (P1, P2)}

    backends = _backends(other=other)
    backends.cited = lambda policy: ["beta"]
    model = pmodel.build_model(SPEC, 0, POOLS, _registry())
    _, rows, _ = _run(backends)
    signature = cluster.signature(next(r for r in rows if r["index"] == 0 and r["kind"] == "lane_b"))
    assert sweep.reproducer_check(signature, backends)(model)
    backends.render = lambda m: sweep.Views(sample={"s": 1}, export=m.sections, export_only=frozenset({"beta"}))
    assert not sweep.reproducer_check(signature, backends)(model)


def test_a_report_and_the_combined_coverage_give_the_same_figures(tmp_path) -> None:
    """The report listed the other provider's unreachable cells too: 324 of them for either provider."""
    policy = "GWS.CALENDAR.1.1v1"
    aggregate = {**summary.new_aggregate(), "tenants": 60, "rendered": 60}
    aggregate["cells"] = {policy: {"met/no_unit_violates": {"pass": {"agree": 60}}}}
    unreachable = ROOT / "scripts" / "scuba-parity-unreachable.json"
    listed = coverage.load_unreachable(json.loads(unreachable.read_text(encoding="utf-8")))
    for provider, count in (("gws", 177), ("m365", 147)):
        out = tmp_path / provider
        shard = out / provider / "shard-0-of-1"
        shard.mkdir(parents=True)
        (shard / "aggregate.json").write_text(json.dumps(aggregate), encoding="utf-8")
        (shard / "rows.jsonl").write_text("", encoding="utf-8")
        (shard / "timings.json").write_text("{}", encoding="utf-8")
        _header(out, provider)
        brief = _report(out, "--unreachable", str(unreachable))["coverage"]["cells"]
        assert cli.main(["coverage", "--hits", str(out / "cell-hits.json"), "--unreachable", str(unreachable),
                         "--write", str(out / "combined.json")]) == 0
        single = json.loads((out / "coverage.json").read_text(encoding="utf-8"))["cells"]
        assert single == json.loads((out / "combined.json").read_text(encoding="utf-8"))["cells"]
        assert brief == {provider: summary.coverage_brief(single[provider])} and brief[provider]["unreachable"] == count
        assert single[provider]["cells_unreachable"] == sorted(coverage.cells_of_provider(listed, provider))


def _publishable(out: Path) -> bool:
    return _report(out)["providers"]["gws"]["publishable"]


def _clean_shards(out: Path) -> list[Path]:
    """Both shards of a whole run on which the two sides agree everywhere: a publishable sweep."""
    directories = [out / "gws" / f"shard-{i}-of-2" for i in range(2)]
    for i, directory in enumerate(directories):
        sweep.run_shard(SPEC, i, 2, _backends(), directory, entries=[], pools=POOLS, registry=_registry())
    _header(out)
    return directories


@pytest.mark.parametrize("stop_before", ["timings.json", ".aggregate.json.tmp", "aggregate.json"])
def test_a_shard_interrupted_between_two_files_is_not_publishable(tmp_path, monkeypatch, stop_before) -> None:
    import shutil

    class Interrupted(BaseException):
        pass

    whole, last = _clean_shards(tmp_path)
    assert _publishable(tmp_path) and sorted(p.name for p in last.iterdir()) == sorted(sweep.SHARD_FILES)
    shutil.rmtree(last)
    write, replace = Path.write_text, os.replace

    def write_text(self, *args, **kwargs):
        if self.name == stop_before:
            raise Interrupted
        return write(self, *args, **kwargs)

    def os_replace(source, target):
        if Path(target).name == stop_before:
            raise Interrupted
        return replace(source, target)

    with monkeypatch.context() as patched:
        patched.setattr(Path, "write_text", write_text)
        patched.setattr(os, "replace", os_replace)
        with pytest.raises(Interrupted):
            sweep.run_shard(SPEC, 1, 2, _backends(), last, entries=[], pools=POOLS, registry=_registry())
    assert (last / "rows.jsonl").exists() and not (last / "aggregate.json").exists()
    assert not _publishable(tmp_path)
    shutil.rmtree(whole)
    assert cli.main(["report", "--out", str(tmp_path)]) == 2  # nothing complete is left


@pytest.mark.parametrize("missing", [["rows.jsonl"], ["timings.json"], ["rows.jsonl", "timings.json"]])
def test_a_shard_without_one_of_its_files_is_not_publishable(tmp_path, capsys, missing) -> None:
    """Older sweeps wrote the counts first, so an interrupted shard has them and lacks its rows or timings."""
    _, last = _clean_shards(tmp_path)
    for name in missing:
        (last / name).unlink()
    capsys.readouterr()
    assert not _publishable(tmp_path)
    assert "files are missing from shard-1-of-2" in capsys.readouterr().err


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


def _drive_tenant(top: str, units: dict[str, str], sharing: dict[str, str]) -> pmodel.TenantModel:
    """A tenant with the Drive service state per unit and an external sharing mode on the named units."""
    rows = [("drive_and_docs_service_status", unit, {"serviceState": state}) for unit, state in {"ou:root": top, **units}.items()]
    rows += [("drive_and_docs_external_sharing", unit, {"externalSharingMode": mode}) for unit, mode in sharing.items()]
    sections = {"gws_tenant": {"top_unit": "ou:root", "org_units": {"ou:root": None, "ou:a": "ou:root"}, "complete": True},
                "gws_policies": {"complete": True, "policies": [
                    {"unit": unit, "unit_kind": "org_unit", "section": section, "sort_order": 1, "value": value}
                    for section, unit, value in rows]}}
    return pmodel.TenantModel(1, 0, "gws", "2026-11-25", 10, "p", sections=sections)


@pytest.mark.parametrize(("top", "units", "sharing", "category"), [
    # The sub-unit turns the service on and takes the top unit's setting: ScubaGoggles does not judge it.
    ("DISABLED", {"ou:a": "ENABLED"}, {"ou:root": "ALLOWED"}, "documented_divergence"),
    ("DISABLED", {"ou:a": "ENABLED"}, {"ou:a": "ALLOWED"}, "disagreement"),
    ("ENABLED", {"ou:a": "ENABLED"}, {"ou:root": "ALLOWED"}, "disagreement"),
    ("ENABLED", {}, {"ou:root": "DISALLOWED"}, "disagreement")])
def test_an_inherited_setting_explains_a_difference_only_where_the_tenant_has_one(top, units, sharing, category) -> None:
    policy = "GWS.DRIVEDOCS.1.1v1"
    entries = [e for e in cli.load_divergences() if e["policy_id"] == policy]
    backends = sweep.Backends("gws", (policy,), None, None, None)
    rows = sweep.judge(_drive_tenant(top, units, sharing), backends,
                       {policy: {"verdict": "not_met", "reason_code": "unit_violates"}},
                       {policy: sweep.Theirs("Pass", "pass", "t")}, entries, {}, summary.new_aggregate())
    assert [row["category"] for row in rows] == [category]


@pytest.mark.parametrize("policy", [f"GWS.COMMONCONTROLS.{n}v1" for n in ("1.1", "1.2", "1.3", "1.4", "1.5", "6.2")])
def test_the_clock_and_break_glass_entries_explain_nothing_in_a_sweep(policy) -> None:
    backends = sweep.Backends("gws", (policy,), None, None, None)
    rows = sweep.judge(pmodel.TenantModel(1, 0, "gws", "2026-11-25", 10, "p"), backends,
                       {policy: {"verdict": "met", "reason_code": "toy"}},
                       {policy: sweep.Theirs("Fail", "fail", "t")}, cli.load_divergences(), {}, summary.new_aggregate())
    assert [row["category"] for row in rows] == ["disagreement"]


@pytest.mark.parametrize(("policy", "reason", "export", "real"), [
    ("MS.POWERBI.1.1v1", "setting_disabled", {"powerbi_access_denied_reason": None}, {"powerbi_access_denied_reason": ""}),
    ("MS.POWERPLATFORM.2.1v1", "default_environment_covered", {"tenant_id": " CF70E817-55f8-4753-b2fe-029453d13581"},
     {"tenant_id": "cf70e817-55f8-4753-b2fe-029453d13581"}),
    ("MS.AAD.5.3v1", "admin_consent_workflow_on",
     {"directory_settings": [{"Values": [{"Name": "EnableAdminConsentRequests", "Value": "true"}]}]},
     {"directory_settings": [{"DisplayName": "Consent Policy Settings",
                              "Values": [{"Name": "EnableAdminConsentRequests", "Value": "true"}]}]})])
def test_a_generated_state_explains_a_difference_only_when_the_export_holds_it(policy, reason, export, real) -> None:
    backends = sweep.Backends("m365", (policy,), None, None, None)
    found = [sweep.judge(pmodel.TenantModel(1, 0, "m365", "2026-11-25", 10, "p"), backends,
                         {policy: {"verdict": "met", "reason_code": reason}}, {policy: sweep.Theirs("Fail", "fail", "t")},
                         cli.load_divergences(), {}, summary.new_aggregate(), held)[0]["category"]
             for held in (export, real, {}, None)]
    assert found == ["documented_divergence", "disagreement", "disagreement", "disagreement"]


@pytest.mark.parametrize("script", ["echo 'Version: 1.19.0'", "exit 1"])
def test_a_sweep_refuses_an_opa_that_is_not_the_pinned_version(tmp_path, script) -> None:
    from scuba_parity.opa_batch import require_pinned_opa
    from scuba_parity.pins import OPA_VERSION
    opa = tmp_path / "opa"
    opa.write_text(f"#!/bin/sh\necho 'Version: {OPA_VERSION}'\n", encoding="utf-8")
    opa.chmod(0o755)
    require_pinned_opa(opa)
    opa.write_text(f"#!/bin/sh\n{script}\n", encoding="utf-8")
    for provider in ("m365", "gws"):
        with pytest.raises(ValueError, match="OPA"):
            sweep.real_backends(provider, SPEC, opa=opa, scubagear=tmp_path, scubagoggles=tmp_path, goggles_venv=tmp_path)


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
    # --spe is not taken for --spec; the privacy-safe parser names no argument in its error
    assert "error: invalid arguments" in capsys.readouterr().err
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
    # The pre-triage entries default to intended; a triage entry (D2000 and up, cite ``parity-... D<id>``, plan D12)
    # states its kind, from the harness's divergence kinds.
    entries = tool.load_divergences()
    assert all(("kind" in entry) == (int(entry["id"][1:]) >= 2000) for entry in entries)
    assert all(entry["kind"] in compare.DIVERGENCE_KINDS for entry in entries if "kind" in entry)


# --- gated: the real backends --------------------------------------------------------------------------------


def _env(name: str) -> Path:
    value = os.getenv(name)
    if not value or not Path(value).exists():
        pytest.skip(f"set {name}")
    return Path(value)


def test_real_m365_upstream_classes_equal_the_reporter_results(tmp_path) -> None:
    opa, gear = _env("AUDITEX_TEST_OPA"), _env("AUDITEX_TEST_SCUBAGEAR")
    fixtures = ROOT / "tests" / "fixtures" / "scubagear-export"
    export = json.loads((fixtures / "mocktenant-provider-export.json").read_text())
    call = sweep.m365_upstream(opa, gear)
    answers = call([sweep.Views(export=export), sweep.Views(export=export)])
    assert answers[0] == answers[1]
    from azure_tenant_audit.scuba_assessment import policy_catalogue
    assert len(answers[0]) >= 80 and set(answers[0]) & set(policy_catalogue()["policies"])  # the mock export is sparse
    assert {t.result for t in answers[0].values()} <= set(compare.CISA_RESULTS) | {"conflicting rows"}
    # The fixture has two Global Administrators, including one federated account. AAD 7.1 passes and 7.3 fails.
    expected = {"MS.AAD.7.1v1": ("Pass", "pass"), "MS.AAD.7.3v1": ("Fail", "fail")}
    assert {pid: (answers[0][pid].result, answers[0][pid].klass) for pid in expected} == expected

    report = json.loads((fixtures / "mocktenant-scubaresults.json").read_text())
    assert report["Raw"] == export
    controls = [row for row in report["Results"]["AAD"][0]["Controls"] if row["Control ID"] in expected]
    assert {row["Control ID"]: row["Result"] for row in controls} == {"MS.AAD.7.1v1": "Pass", "MS.AAD.7.3v1": "Warning"}
    for row, overlay in zip(controls, ("Omitted", "Incorrect result"), strict=True):
        row["OriginalResult"], row["Result"] = row["Result"], overlay
    report["Results"]["AAD"][0]["Controls"] = controls
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    reported = importlib.import_module("scuba-parity").load_cisa(path)["rows"]
    assert reported == {"MS.AAD.7.1v1": {"result": "Omitted", "verdict": "pass"},
                        "MS.AAD.7.3v1": {"result": "Incorrect result", "verdict": "fail"}}
    assert {pid: row["verdict"] for pid, row in reported.items()} == {pid: answers[0][pid].klass for pid in expected}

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


# --- upstream faults, the module renderer ---------------------------------------------------------------------------

CONFLICT = ("OPA eval failed: 1 error occurred: Utils.rego:230: eval_conflict_error: complete rules must not produce "
            "multiple outputs")


def test_an_opa_fault_is_an_upstream_error_row_not_a_harness_failure() -> None:
    assert sweep.upstream_class(f"RuntimeError: {CONFLICT} @ opa_batch.py:27") == ("eval_conflict_error", "Utils.rego:230")
    assert sweep.upstream_class("RuntimeError: OPA eval failed: boom") is None  # no Rego line: OPA itself failed
    assert sweep.upstream_class("ValueError: invalid OPA result") is None

    def upstream(batch):
        if any(v.export["alpha"]["size"] == 4 for v in batch):
            raise RuntimeError(CONFLICT)  # two tied events of one setting: the whole batch fails
        return [_theirs(v.export) for v in batch]

    aggregate, rows, _ = _run(_backends(upstream=upstream), batch=16)
    broken = [r for r in rows if r["kind"] == "upstream_error"]
    assert broken and aggregate["upstream_errors"] == len(broken) and aggregate["harness"] == 0
    assert {(r["class"], r["rego"]) for r in broken} == {("eval_conflict_error", "Utils.rego:230")}
    assert aggregate["rendered"] == 60 - len(broken) and not [r for r in rows if r["kind"] == "judgement"]
    clusters = cluster.cluster(rows)
    assert [c["signature"]["lane"] for c in clusters] == ["upstream"]
    merged = summary.merge_aggregates([aggregate, aggregate])
    assert merged["upstream_errors"] == 2 * len(broken)
    block = summary.summarise({"gws": aggregate}, pins={}, specs={"gws": {"count": 60}})["providers"]["gws"]
    # Counted apart from the harness failures, but too many of them for the figure to be published.
    assert block["upstream_errors"] == len(broken) and block["publishable"] is False
    holds = sweep.reproducer_check(clusters[0]["signature"], _backends(upstream=upstream))
    example = clusters[0]["examples"][0]
    assert holds(pmodel.build_model(SPEC, example["index"], POOLS, _registry()))


def test_goggles_rego_fault_falls_back_per_tenant_without_rerunning_the_driver(monkeypatch, tmp_path) -> None:
    from scuba_parity import goggles_driver as driver
    runs = []

    def run_providers(samples, **_):
        runs.append(len(samples))
        return [{"tenant": s["n"]} for s in samples]

    def evaluate_rego(opa, checkout, providers, now_ns=None):
        assert now_ns is None  # gws_upstream passes the clock it was built with
        if any(p["tenant"] == 3 for p in providers):
            raise RuntimeError(CONFLICT)
        return [{"chat": [{"PolicyId": P1, "RequirementMet": True, "Criticality": "Shall", "ReportDetails": "ok"}]}
                for _ in providers]

    monkeypatch.setattr(sweep, "_verify_digests", lambda *a: None)
    monkeypatch.setattr(driver, "venv_python", lambda venv: "python")
    monkeypatch.setattr(driver, "run_providers", run_providers)
    monkeypatch.setattr(driver, "evaluate_rego", evaluate_rego)
    call = sweep.gws_upstream(tmp_path, tmp_path, tmp_path)
    answers = call([sweep.Views(sample={"n": n}) for n in range(6)])
    assert runs == [6]  # the driver ran once for the whole batch
    assert [isinstance(a, sweep.Failure) for a in answers] == [False, False, False, True, False, False]
    assert sweep.upstream_class(answers[3].error) == ("eval_conflict_error", "Utils.rego:230")


def test_gws_renderer_keeps_the_directory_org_units_and_the_policy_rows_name_them(gws_render_models) -> None:
    for built, views in gws_render_models:
        sample = views.sample
        units = {row["orgUnitId"] for row in sample["google_directory"]["orgUnits"]["value"]}
        assert "id:root-ou" in units  # the directory builder's rows, with the id Google and the Policy API rows use
        for row in sample["google_policies"]["policySettings"]["value"]:
            target = row["policyQuery"].get("orgUnit")
            if target:
                assert f"id:{target.removeprefix('orgUnits/')}" in units
        for key in ("google_directory", "google_sso_assignments", "google_dns_posture", "google_setting_events",
                    "google_policies", *sweep.GWS_BASE):
            assert key in sample
        assert views.domain == built.sections["gws_directory"]["domain"]


@pytest.fixture(scope="module")
def gws_render_models():
    spec = parse_parity_spec({**RAW, "count": 12})
    pmodel.load_builders()
    render = sweep.module_renderer("gws")
    return [(m, render(m)) for m in (pmodel.build_model(spec, i, POOLS) for i in range(12))]


def test_m365_renderer_composes_one_tenant_into_two_views() -> None:
    raw = {**RAW, "provider": "m365", "count": 10}
    spec = parse_parity_spec(raw)
    pools = load_pools("m365")
    pmodel.load_builders()
    render = sweep.module_renderer("m365")
    demo = json.loads(sweep._DEMO_SAMPLE.read_text(encoding="utf-8"))
    sample_keys: set[str] = set()
    export_keys: set[str] = set()
    for index in range(10):
        built = pmodel.build_model(spec, index, pools)
        views = render(built)
        tenant = built.sections.get("tenant_id")
        if isinstance(tenant, str):
            assert views.export["tenant_id"] == tenant and views.export["tenant_details"] == {"TenantId": tenant}
            assert json.dumps(tenant)[1:-1] in json.dumps(views.sample)
        assert views.export["scuba_config"]["M365Environment"] == "commercial"
        assert sweep._DEMO_TENANT_ID not in json.dumps(views.sample)  # one tenant identity in the sample
        assert "onedrive_posture" not in views.sample
        sample_keys |= {k for k, v in views.sample.items() if v != demo.get(k)}
        export_keys |= set(views.export)
    # every builder module's collectors are laid over the base (a boundary tenant may drop a section, so: any tenant)
    assert {"conditional_access", "exchange_policy", "teams_policy", "sharepoint_access", "power_bi"} <= sample_keys
    assert {"conditional_access_policies", "aad_successful_commands", "exo_successful_commands", "SPO_tenant",
            "teams_successful_commands"} <= export_keys


def test_rego_coverage_skips_the_tenant_whose_input_makes_opa_raise(tmp_path) -> None:
    fake = tmp_path / "opa"
    fake.write_text("""#!/usr/bin/env python3
import json, sys
tenants = json.load(sys.stdin)["tenants"]
if any(t.get("bad") for t in tenants):
    print(json.dumps({"errors": [{"code": "eval_conflict_error"}]}))
    sys.exit(2)
if "--coverage" in sys.argv:
    print(json.dumps({"coverage": {"files": {"/x/A.rego": {"covered_lines": len(tenants), "not_covered_lines": 1}}}}))
else:
    print(json.dumps([[[] for _ in tenants]]))
""")
    fake.chmod(0o755)
    got = coverage.rego_coverage(fake, "pkg", [tmp_path / "A.rego"], [{"n": 1}, {"bad": True}, {"n": 2}])
    assert got["files"] == {"A.rego": {"covered": 2, "total": 3}}  # the two good tenants only
    with pytest.raises(RuntimeError):
        coverage.rego_coverage(fake, "pkg", [tmp_path / "A.rego"], [{"bad": True}])


def test_an_invalid_replay_bundle_is_a_row_and_its_reproducer_minimises_to_the_section() -> None:
    def other(model, views):
        if model.sections["alpha"]["size"] > 7:  # the planted product defect: this input makes the bundle invalid
            sweep.BUNDLE_ISSUES.append("duplicate_record_key")
        return {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}

    registry = _registry()
    backends = _backends(other=other)
    aggregate, rows, _ = _run(backends, registry)
    bundles = [r for r in rows if r["kind"] == "bundle_invalid"]
    assert bundles and aggregate["invalid_bundles"] == len(bundles) and aggregate["harness"] == 0
    found = cluster.cluster(rows)
    assert [c["signature"]["lane"] for c in found] == ["bundle"] and found[0]["signature"]["issue"] == "duplicate_record_key"
    result = sweep.minimise_cluster(found[0], SPEC, backends, pools=POOLS, registry=registry)
    assert result["reproduces"] and list(result["sections"]) == ["alpha"]


def test_a_lane_b_difference_on_an_export_only_section_is_classified_not_expressible() -> None:
    """A difference on a policy citing a section only the export can carry is a not_expressible row, kept out of the
    lane B difference count; a difference elsewhere on the same tenant still counts."""
    def render(model):
        held = frozenset({"beta"}) if model.index % 10 == 0 else frozenset()
        return sweep.Views(sample={"s": 1}, export=model.sections, export_only=held)

    def other(model, views):
        out = {p: {"verdict": v, "reason_code": "toy"} for p, v in _truth(model.sections).items()}
        if model.index % 5 == 0:
            out[P2] = {"verdict": "not_assessed", "reason_code": "other_path"}
        return out

    backends = _backends(other=other, render=render)
    backends.cited = lambda policy: ["beta"] if policy == P2 else ["alpha"]
    aggregate, rows, _ = _run(backends)
    held = [r for r in rows if r["kind"] == "not_expressible"]
    assert len(held) == 6 and aggregate["lane_b_not_expressible"] == 6 and aggregate["lane_b_ne"] == {P2: 6}
    assert held[0]["sections"] == ["beta"] and held[0]["other_cell"] == "not_assessed/other_path"
    assert aggregate["lane_b_differences"] == 6  # indexes 5, 15, ... carry no export-only section
    merged = summary.merge_aggregates([aggregate, {**summary.new_aggregate(), "tenants": 1}])
    block = summary.summarise({"gws": merged}, pins={}, specs={})["providers"]["gws"]["lane_b"]
    assert block["not_expressible"] == 6 and block["differences"] == 6
    sig = cluster.signature(held[0])
    assert sig["lane"] == "not_expressible" and sig["sections"] == ["beta"]


def test_m365_views_mark_export_only_sections_and_never_fall_back_to_the_demo_tenant() -> None:
    raw = {**RAW, "provider": "m365", "count": 4}
    spec = parse_parity_spec(raw)
    pmodel.load_builders()
    render = sweep.module_renderer("m365")
    model = pmodel.build_model(spec, 1, load_pools("m365"))
    model.sections["SPO_tenant"] = {"not": "a list"}  # a shape no collector returns
    model.sections["transport_rule"] = "junk"
    del model.sections["remote_domains"]  # a section the tenant lacks
    views = render(model)
    assert {"SPO_tenant", "transport_rule"} <= views.export_only and "remote_domains" not in views.export_only
    assert "sharePointSettings" not in views.sample.get("sharepoint_access", {})  # not the demo tenant's settings
    assert "remoteDomains" not in views.sample["exchange_policy"]


def test_m365_views_mark_the_licence_and_accepted_domains_the_sample_path_cannot_derive() -> None:
    raw = {**RAW, "provider": "m365", "count": 4}
    spec = parse_parity_spec(raw)
    pmodel.load_builders()
    render = sweep.module_renderer("m365")
    pools = load_pools("m365")
    # The sample derives defender_license from the two Defender reads: a read no cmdlet returns leaves it unknown there.
    model = pmodel.build_model(spec, 1, pools)
    model.sections["defender_license"] = True
    model.sections["atp_policy_for_o365"] = None
    assert {"atp_policy_for_o365", "defender_license"} <= render(model).export_only
    model = pmodel.build_model(spec, 1, pools)
    model.sections["atp_policy_rules"] = [{"Identity": "x"}]
    assert "defender_license" not in render(model).export_only
    # The collector projection withholds accepted domains on a missing text field or on one Name used twice.
    for rows in ([{"Name": "a.example"}], [{"Name": "a.example", "DomainName": None}],
                 [{"Name": "a.example", "DomainName": "a.example"}, {"Name": "a.example", "DomainName": "b.example"}]):
        model = pmodel.build_model(spec, 1, pools)
        model.sections["accepted_domains"] = rows
        assert "accepted_domains" in render(model).export_only
    model = pmodel.build_model(spec, 1, pools)
    model.sections["accepted_domains"] = [{"Name": "a.example", "DomainName": "a.example"}]
    assert "accepted_domains" not in render(model).export_only


def test_gws_no_longer_marks_policies_model_only_for_a_malformed_two_step_row() -> None:
    """The replay now attributes a malformed 2-step verification row to its own scope, as live (T6 defect 2)."""
    sections = {"gws_policies": {"complete": True, "policies": []}}
    bad = {"type": "ADMIN", "policyQuery": {"orgUnit": "orgUnits/root-ou", "sortOrder": 1},
           "setting": {"type": "settings/security.two_step_verification_enforcement_factor",
                       "value": {"allowedSignInFactorSet": None}}}
    good = {"type": "ADMIN", "policyQuery": {"orgUnit": "orgUnits/root-ou", "sortOrder": 1},
            "setting": {"type": "settings/sites.service_status", "value": {"serviceState": "ENABLED"}}}
    sample = {"google_policies": {"twoStepVerificationPolicies": {"value": [bad]}, "policySettings": {"value": [bad, good]}}}
    assert sweep.gws_model_only(sections, sample) == frozenset()


def test_gws_marks_an_unread_sso_section_model_only() -> None:
    """An unread SSO read renders as the failure envelope, which the replay reads as incomplete, not not-collected."""
    assert sweep.gws_model_only({"gws_sso": {"collection_status": "not_collected"}}, {}) == {"gws_sso"}
    assert sweep.gws_model_only({"gws_sso": {"complete": True, "assignments": []}}, {}) == frozenset()


def test_a_failed_api_prerequisite_reads_as_upstream_error() -> None:
    """The ScubaGoggles reporter shows Error for a test whose API prerequisite upstream recorded as failed."""
    row = {"PolicyId": "GWS.COMMONCONTROLS.6.2v1", "Criticality": "Shall", "RequirementMet": False,
           "NoSuchEvent": False, "ReportDetails": "x", "Prerequisites": ["directory/v1/users/list"]}
    assert sweep.theirs_from_rows([row], "gws")["GWS.COMMONCONTROLS.6.2v1"].klass == "fail"
    failed = frozenset({"directory/v1/users/list"})
    assert sweep.theirs_from_rows([row], "gws", failed)["GWS.COMMONCONTROLS.6.2v1"].klass == "error"
    policy_only = {**row, "Prerequisites": ["policy/x_service_status.serviceState"]}
    assert sweep.theirs_from_rows([policy_only], "gws", frozenset({"policy/x_service_status.serviceState"}))[
        "GWS.COMMONCONTROLS.6.2v1"].klass == "fail"


def test_gws_marks_an_unread_event_section_model_only() -> None:
    """The raw sample can only say an event read failed; the replay then reads it incomplete, not not-collected."""
    sections = {"gws_setting_events": {"collection_status": "not_collected"}}
    assert sweep.gws_model_only(sections, {}) == {"gws_setting_events"}
    assert sweep.gws_model_only({"gws_setting_events": {"complete": True, "events": []}}, {}) == frozenset()


def test_unreachable_list_loads_cells_with_reasons_and_flags_a_hit_listing() -> None:
    from scuba_parity import coverage
    cell = "GWS.CALENDAR.1.1v1|not_assessed/data_unusable_setting_value"
    assert coverage.load_unreachable({"cells": [{"cell": cell, "reason": "settings.py:1 - why"}]}) == [cell]
    assert coverage.load_unreachable([cell]) == [cell]
    for bad in ({"cells": [{"cell": cell}]}, {"cells": [cell, cell]}, ["GWS.CALENDAR.1.1v1|bogus"], {"cells": 3}):
        with pytest.raises(ValueError):
            coverage.load_unreachable(bad)
    catalogue = {"GWS.CALENDAR.1.1v1": {"met/no_unit_violates", "not_assessed/data_unusable_setting_value"}}
    cells = {"GWS.CALENDAR.1.1v1": {"met/no_unit_violates": {"pass": {"agree": 60}}}}
    result = coverage.cell_coverage(cells, catalogue, [cell])
    assert result["cells_unhit"] == [] and result["cells_unreachable_hit"] == []
    cells["GWS.CALENDAR.1.1v1"]["not_assessed/data_unusable_setting_value"] = {"pass": {"documented_divergence": 2}}
    result = coverage.cell_coverage(cells, catalogue, [cell])
    assert result["cells_unreachable_hit"] == [{"cell": cell, "hits": 2}] and result["cells_thin"] == []
    assert coverage.cell_coverage(cells, catalogue)["cells_thin"] == [{"cell": cell, "hits": 2}]


def test_coverage_command_adds_hits_across_runs(tmp_path) -> None:
    from scuba_parity import coverage
    catalogue = coverage.catalogue_cells("gws")
    policy = sorted(catalogue)[0]
    cell = sorted(catalogue[policy])[0]
    for name, hits in (("a.json", 30), ("b.json", 25)):
        (tmp_path / name).write_text(json.dumps({"gws": {f"{policy}|{cell}": hits}}))
    out = tmp_path / "combined.json"
    assert cli.main(["coverage", "--hits", str(tmp_path / "a.json"), str(tmp_path / "b.json"), "--write", str(out)]) == 0
    combined = json.loads(out.read_text())["cells"]["gws"]
    assert f"{policy}|{cell}" not in combined["cells_unhit"]
    assert all(item["cell"] != f"{policy}|{cell}" for item in combined["cells_thin"])  # 30 + 25 reaches the target


def test_shipped_unreachable_list_is_valid_and_names_catalogue_cells() -> None:
    from scuba_parity import coverage
    path = ROOT / "scripts" / "scuba-parity-unreachable.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    cells = coverage.load_unreachable(document)
    known = {f"{p}|{c}" for provider in ("m365", "gws") for p, cs in coverage.catalogue_cells(provider).items() for c in cs}
    assert set(cells) <= known


# ScubaGear's PowerShell export providers live in the pinned upstream checkout, not in this repository.
_UPSTREAM_MODULES = {"ExportAADProvider.psm1", "ExportSecuritySuiteProvider.psm1", "ExportPowerPlatformProvider.psm1"}


def _rule_sources(reason: str) -> list[tuple[str, list[int]]]:
    import re
    found = []
    for match in re.finditer(r"([\w/.-]+\.(?:py|psm1))(?::([\d,\- ]+\d))?", reason):
        lines = [int(n) for n in re.findall(r"\d+", match.group(2) or "")]
        found.append((match.group(1), lines))
    return found


def test_every_unreachable_cell_cites_a_rule_line_that_exists() -> None:
    """Each claimed unreachable cell names the rule line that cannot produce it: a file of this repository (a full
    path, or a module name under src/ that resolves) at lines the file holds, or a pinned ScubaGear export provider."""
    from scuba_parity import coverage
    document = json.loads((ROOT / "scripts" / "scuba-parity-unreachable.json").read_text(encoding="utf-8"))
    cells = coverage.load_unreachable(document)
    assert (len(cells), sum(c.startswith("GWS.") for c in cells), sum(c.startswith("MS.") for c in cells)) == (324, 177, 147)
    sources = {path.name: [] for path in (ROOT / "src").rglob("*.py")}
    for path in (ROOT / "src").rglob("*.py"):
        sources[path.name].append(path)
    unexplained = []
    for entry in document["cells"]:
        cited = _rule_sources(entry["reason"])
        ok = bool(cited) and any(lines for _, lines in cited)
        for name, lines in cited:
            if Path(name).name in _UPSTREAM_MODULES:
                continue
            candidates = [ROOT / name] if "/" in name else sources.get(name, [])
            sizes = [len(p.read_text(encoding="utf-8").splitlines()) for p in candidates if p.is_file()]
            if not sizes or (lines and not any(max(lines) <= size for size in sizes)):
                ok = False
        if not ok:
            unexplained.append(entry["cell"])
    assert unexplained == []


def test_parallel_shards_never_read_a_half_written_run_header(tmp_path) -> None:
    # Shards of one provider start together and share run-<provider>.json; one must never read it while another is
    # still writing it (seen as "Expecting value: line 1 column 1" on a 10-shard replay).
    import threading

    header = {"spec": {"seed": 6101}, "builders": {f"section-{i}": "x" * 64 for i in range(20000)}}
    errors: list[str] = []
    for attempt in range(8):
        held = tmp_path / f"run-{attempt}.json"
        start = threading.Barrier(16)

        def shard(held: Path = held, start: threading.Barrier = start) -> None:
            start.wait()
            try:
                cli._hold_header(held, header)
            except Exception as exc:  # noqa: BLE001 - every failure is the finding
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=shard) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert json.loads(held.read_text(encoding="utf-8")) == header
    assert errors == []
    assert sorted(path.name for path in tmp_path.iterdir()) == [f"run-{i}.json" for i in range(8)]


def test_a_sweep_records_its_teams_overlay_and_refuses_another_one(tmp_path, monkeypatch, capsys) -> None:
    from synth_tenants.parity import m365_collab as collab

    def overlay(mode: str) -> None:
        monkeypatch.setattr(collab, "_teams_rows", lambda: ({"broadcast_policies": [{"BroadcastRecordingMode": mode}]},))

    def judged(spec, shard, shards, backends, directory, **options):
        directory.mkdir(parents=True)
        aggregate = {**summary.new_aggregate(), "tenants": 2}
        (directory / "aggregate.json").write_text(json.dumps(aggregate), encoding="utf-8")
        return aggregate

    monkeypatch.setattr(cli, "make_backends", lambda *args: _backends())
    monkeypatch.setattr(cli.sweep, "run_shard", judged)
    monkeypatch.setattr(cli, "rego_lines", lambda *args: {"covered": 1, "total": 1, "percent": 100.0, "files": {}})
    spec, out = tmp_path / "spec.json", tmp_path / "out"
    spec.write_text(json.dumps({**RAW, "provider": "m365", "count": 4}), encoding="utf-8")

    def run(shard: str) -> int:
        return cli.main(["run", "--spec", str(spec), "--provider", "m365", "--shard", shard, "--out", str(out)])

    regenerate = ["report", "--out", str(out), "--rego-coverage"]
    overlay("ModeA")
    assert run("0/2") == 0
    header = json.loads((out / "run-m365.json").read_text(encoding="utf-8"))
    assert header["pool_id"] == load_pools("m365").digest() != header["teams_pool_id"]
    overlay("ModeB")
    assert run("1/2") == 2
    assert "another spec, pins, pools or builders" in capsys.readouterr().err
    assert cli.main(regenerate) == 2
    assert "recorded other pools" in capsys.readouterr().err
    overlay("ModeA")
    assert run("1/2") == 0
    assert cli.main(regenerate) == 0
    recorded = json.loads((out / "summary.json").read_text(encoding="utf-8"))["specs"]["m365"]
    assert (recorded["pool_id"], recorded["teams_pool_id"]) == (header["pool_id"], header["teams_pool_id"])

    # A run from before the overlay was recorded still reports; only regenerating its tenants is refused.
    del header["teams_pool_id"]
    (out / "run-m365.json").write_text(json.dumps(header), encoding="utf-8")
    assert cli.main(["report", "--out", str(out)]) == 0
    assert cli.main(regenerate) == 2

    # --minimise regenerates tenants only for a cluster that no documented divergence explains.
    minimised = []
    monkeypatch.setattr(cli.sweep, "minimise_cluster", lambda item, *args, **options: minimised.append(item) or {})
    cluster = {"id": "c1", "categories": ["documented_divergence"], "documented": [], "signature": {"lane": "A"}}
    monkeypatch.setattr(cli.clustering, "cluster", lambda rows: [dict(cluster)])
    minimise_report = ["report", "--out", str(out), "--minimise", "3"]
    assert cli.main(minimise_report) == 0
    cluster["categories"] = []
    capsys.readouterr()
    assert cli.main(minimise_report) == 2
    assert "recorded other pools" in capsys.readouterr().err
    assert minimised == []


def test_failed_setting_event_read_renders_a_collector_error() -> None:
    from synth_tenants.parity.gws_events import render_events

    sections = {"gws_setting_events": {"complete": False, "window_start": "2026-01-01T00:00:00Z",
                                       "window_end": "2026-11-25T00:00:00Z", "events": []}}
    assert render_events(sections) == {
        "google_setting_events": {"settingEvents": {"error": "Forbidden", "error_class": "insufficient_permissions"}}
    }


@pytest.mark.parametrize(("rule", "expected"), [
    ({"PrependSubject": " "}, True), ({"PrependSubject": "\u3164"}, True), ({"PrependSubject": "[External]"}, False), ({"PrependSubject": ""}, False), ({"PrependSubject": None}, False),
    ({"PrependSubject": " ", "State": "Disabled"}, False), ({"PrependSubject": " ", "FromScope": None}, False),
])
def test_the_invisible_warning_is_documented_only_where_the_export_holds_one(rule: dict, expected: bool) -> None:
    from scuba_parity.conditions import holds

    row = {"State": "Enabled", "Mode": "Enforce", "FromScope": "NotInOrganization", **rule}
    assert holds("subject_prefix_without_visible_text", "MS.EXO.7.1v1", {}, {"transport_rule": [row]}) is expected
    assert holds("subject_prefix_without_visible_text", "MS.EXO.7.1v1", {}, None) is False
