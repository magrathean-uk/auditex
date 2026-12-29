"""The parity generator core: determinism, shards, pools, the D5 mutators, mixes and the import boundary."""
from __future__ import annotations

import ast
import copy
import importlib
import json
import os
import random
import sys
from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
synth = importlib.import_module("synth-tenants")
from synth_tenants.parity import model, mutators, pools  # noqa: E402
from synth_tenants.parity.draw import DEFAULT_MIX, Boost, Drawer, Mix  # noqa: E402
from synth_tenants.parity.mutators import MISSING, NOT_APPLICABLE, MutationContext  # noqa: E402
from synth_tenants.parity.shard import parse_shard, shard_range  # noqa: E402
from synth_tenants.spec import SpecError, parse_parity_spec, parse_spec  # noqa: E402

AS_OF = datetime(2026, 11, 25, 12, tzinfo=UTC)
CTX = MutationContext(as_of=AS_OF, units=["ou:a", "ou:b"])
RAW = {"family": "parity", "seed": 5, "provider": "gws", "count": 60, "as_of": "2026-11-25", "users": [10, 12]}
ROWS = [
    {"unit": "ou:root", "unit_kind": "org_unit", "section": "s", "sort_order": 1, "value": {"flag": True}},
    {"unit": "ou:a", "unit_kind": "org_unit", "section": "s", "sort_order": 2, "value": {"flag": False}},
]


@pytest.fixture(scope="module")
def gws_pools() -> pools.Pools:
    return pools.load_pools("gws")


def _spec(**changes):
    return parse_parity_spec({**RAW, **changes})


def _lines(spec, gws_pools, indexes) -> list[str]:
    return [model.build_model(spec, i, gws_pools).line() for i in indexes]


def test_seed_and_index_give_byte_identical_models_and_seed_matters(gws_pools) -> None:
    spec = _spec()
    first = _lines(spec, gws_pools, range(spec.count))
    assert first == _lines(spec, gws_pools, range(spec.count))
    assert len(set(first)) > 1
    assert first != _lines(_spec(seed=6), gws_pools, range(spec.count))
    assert _lines(spec, gws_pools, [17]) == [first[17]]  # (seed, index) alone reproduces a tenant


@pytest.mark.parametrize("shared_stream", [False, True], ids=["independent", "shared-stream-control"])
def test_a_new_section_does_not_move_the_others(gws_pools, monkeypatch, shared_stream) -> None:
    spec = _spec()
    if shared_stream:
        tenant_rng = model.tenant_rng
        shared = {}

        def shared_section_rng(seed, index):
            if seed == f"{spec.seed}:users":  # the first stream requested for each build
                shared[index] = tenant_rng(f"{spec.seed}:shared", index)
            if seed in (f"{spec.seed}:gws:gws_tenant", f"{spec.seed}:gws:gws_extra"):
                return shared[index]
            return tenant_rng(seed, index)

        monkeypatch.setattr(model, "tenant_rng", shared_section_rng)

    builder = next(entry.builder for entry in model.REGISTRY.entries("gws") if entry.section == "gws_tenant")

    def build(extra_order=None):
        registry = model.Registry()
        registry.register("gws", "gws_tenant", builder, order=0)
        if extra_order is not None:
            registry.register("gws", "gws_extra", lambda ctx: {"n": ctx.rng.random()}, order=extra_order)
        return [model.build_model(spec, i, gws_pools, registry) for i in range(20)]

    baseline, earlier, later = build(), build(-5), build(5)
    assert [m.users for m in baseline] == [m.users for m in earlier] == [m.users for m in later]
    observed = [m.sections["gws_tenant"] for m in baseline]
    assert [m.sections["gws_tenant"] for m in later] == observed
    if shared_stream:
        assert [m.sections["gws_tenant"] for m in earlier] != observed
        assert earlier[0].sections["gws_extra"] != later[0].sections["gws_extra"]
    else:
        assert [m.sections["gws_tenant"] for m in earlier] == observed
        assert [m.sections["gws_extra"] for m in earlier] == [m.sections["gws_extra"] for m in later]


@pytest.mark.parametrize("count", [1, 7, 60, 1001])
@pytest.mark.parametrize("n", [1, 2, 7, 64])
def test_shards_partition_the_index_range_exactly(count: int, n: int) -> None:
    seen = [i for k in range(n) for i in shard_range(count, k, n)]
    assert seen == list(range(count))


def test_shard_text_is_validated() -> None:
    assert parse_shard("3/8") == (3, 8)
    for bad in ("8/8", "1", "a/b", "0/0", "-1/4"):
        with pytest.raises(ValueError):
            parse_shard(bad)


def test_cli_shards_concatenate_to_the_whole_stream(tmp_path: Path) -> None:
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(RAW), encoding="utf-8")
    whole = tmp_path / "all.jsonl"
    assert synth.main(["parity", "--spec", str(spec), "--out", str(whole)]) == 0
    parts = []
    for i in range(4):
        out = tmp_path / f"s{i}.jsonl"
        assert synth.main(["parity", "--spec", str(spec), "--shard", f"{i}/4", "--out", str(out)]) == 0
        parts.append(out.read_text(encoding="ascii"))
    assert "".join(parts) == whole.read_text(encoding="ascii")
    assert len(whole.read_text(encoding="ascii").splitlines()) == 60


def test_cli_refuses_abbreviated_flags_and_a_bad_spec(tmp_path: Path, capsys) -> None:
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(RAW), encoding="utf-8")
    with pytest.raises(SystemExit):
        synth.main(["parity", "--sp", str(spec)])
    spec.write_text(json.dumps({**RAW, "count": 0}), encoding="utf-8")
    assert synth.main(["parity", "--spec", str(spec), "--out", str(tmp_path / "x")]) == 2
    assert "count" in capsys.readouterr().err


def test_parity_spec_has_no_ten_thousand_cap_and_stays_apart_from_breach_specs() -> None:
    assert _spec(count=100000).count == 100000
    with pytest.raises(SpecError, match="family"):
        parse_parity_spec({k: v for k, v in RAW.items() if k != "family"})
    with pytest.raises(SpecError, match="mix"):
        _spec(mix=[0.5, 0.5, 0.5])
    with pytest.raises(SpecError, match="mutators"):
        _spec(boosts=[{"section": "s", "mix": [0, 0, 1], "mutators": ["nope"]}])
    with pytest.raises(SpecError):  # a parity spec is not a breach spec
        parse_spec(RAW, [], [])


def test_gws_pools_load_from_the_fixtures_and_do_not_depend_on_row_order(gws_pools) -> None:
    assert gws_pools.sources == ["gws-fixtures:1301"]
    assert "true" in gws_pools.values("gws_tenant", "complete")
    assert any("serviceState" in v for v in gws_pools.values("gws_policies", "policies[]"))
    flipped = pools.Pools()
    for key in reversed(gws_pools.keys()):
        for value in reversed(gws_pools.values(*key)):
            flipped.add(*key, json.loads(value))
    assert flipped.digest() == gws_pools.digest()


def test_a_pool_digest_is_kept_until_an_addition_changes_the_pool(gws_pools, monkeypatch) -> None:
    def copied() -> pools.Pools:
        fresh = pools.Pools()
        for key in gws_pools.keys():
            for value in gws_pools.values(*key):
                fresh.add(*key, json.loads(value))
        return fresh

    pool = copied()
    before = pool.digest()
    assert before == gws_pools.digest()
    with monkeypatch.context() as patch:
        patch.setattr(pool, "values", lambda *key: pytest.fail("an unchanged pool was digested again"))
        assert pool.digest() == before
        key = pool.keys()[0]
        pool.add(*key, json.loads(gws_pools.values(*key)[0]))  # already held, so not a change
        assert [model.build_model(_spec(), i, gws_pools).pool_id for i in range(3)] == [before] * 3
        assert pool.digest() == before
    pool.add("new_section", "field", "new value")
    changed = pool.digest()
    assert changed != before
    fresh = copied()
    fresh.add("new_section", "field", "new value")
    assert fresh.digest() == changed


@pytest.mark.parametrize("mutators", [[{}], [["null_value"]], False, "", None, 0, [None]])
def test_a_malformed_mutator_list_is_a_spec_error_without_a_traceback(mutators, tmp_path: Path, capsys) -> None:
    boosts = [{"section": "s", "mix": [0, 0, 1], "mutators": mutators}]
    with pytest.raises(SpecError, match=r"boosts\[0\]: mutators must be a list"):
        _spec(boosts=boosts)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({**RAW, "boosts": boosts}), encoding="utf-8")
    assert synth.main(["parity", "--spec", str(spec), "--out", str(tmp_path / "x")]) == 2
    err = capsys.readouterr().err
    assert "mutators must be a list" in err and "Traceback" not in err


def test_an_omitted_an_empty_and_a_filled_mutator_list_are_valid() -> None:
    boost = {"section": "s", "mix": [0, 0, 1]}
    assert _spec(boosts=[boost]).boosts[0]["mutators"] == []
    assert _spec(boosts=[{**boost, "mutators": []}]).boosts[0]["mutators"] == []
    names = ["null_value", "missing_field"]
    assert _spec(boosts=[{**boost, "mutators": names}]).boosts[0]["mutators"] == names


def test_m365_sample_pool_is_checked_against_its_manifest(tmp_path: Path) -> None:
    loaded = pools.Pools()
    assert pools.load_m365_sample(loaded) == 2242
    assert loaded.values("accepted_domains", "[]")
    bad = tmp_path / "manifest.json"
    bad.write_text(json.dumps({"sample_sha256": "0" * 64}), encoding="utf-8")
    with pytest.raises(pools.PoolError, match="manifest"):
        pools.load_m365_sample(pools.Pools(), manifest=bad)


def _fake_kit(directory: Path, rows: list[dict]) -> tuple[Path, dict[str, str]]:
    payloads = {
        "vectors.jsonl": "".join(json.dumps(r) + "\n" for r in rows).encode(),
        "a2-vectors.jsonl": b"a2",
        "a2-label-overrides.jsonl": b"over",
    }
    for name, data in payloads.items():
        (directory / name).write_bytes(data)
    return directory / "vectors.jsonl", {n: sha256(d).hexdigest() for n, d in payloads.items()}


def test_kit_is_hash_checked_and_only_training_side_rows_feed_pools(tmp_path: Path) -> None:
    rows = [
        {"source_kind": "pack-train", "sections": {"sec": {"field": "visible"}}},
        {"source_kind": "pack-test", "sections": {"sec": {"field": "held-out"}}},
        {"source_kind": "aad-frozen", "sections": {"sec": {"field": "sealed"}}},
    ]
    vectors, pins = _fake_kit(tmp_path, rows)
    loaded = pools.Pools()
    assert pools.load_m365_kit(loaded, vectors, pins) == 1
    assert loaded.values("sec", "field") == ['"visible"']
    (tmp_path / "a2-vectors.jsonl").write_bytes(b"changed")
    with pytest.raises(pools.PoolError, match="a2-vectors.jsonl"):
        pools.load_m365_kit(pools.Pools(), vectors, pins)
    with pytest.raises(pools.PoolError, match="missing"):
        pools.load_m365_kit(pools.Pools(), tmp_path / "nope" / "vectors.jsonl", pins)


def test_real_kit_is_read_when_the_variable_names_it() -> None:
    kit = os.environ.get(pools.KIT_ENV)
    if not kit or not Path(kit).is_file():
        pytest.skip(f"{pools.KIT_ENV} is not set")
    loaded = pools.load_pools("m365")
    assert any(s.startswith("m365-kit:") for s in loaded.sources)


@pytest.mark.parametrize(
    ("name", "value", "check"),
    [
        ("missing_field", 1, lambda v: v is MISSING),
        ("null_value", "x", lambda v: v is None),
        ("empty_list", [1, 2], lambda v: v == []),
        ("out_of_catalogue_enum", "ENABLED", lambda v: isinstance(v, str) and v not in ("ENABLED",)),
        ("bool_as_text", True, lambda v: v in ("true", "True", "TRUE")),
        ("bool_as_text", False, lambda v: v in ("false", "False", "FALSE")),
        ("bool_as_int", True, lambda v: v == 1 and not isinstance(v, bool)),
        ("case_variant", "Enabled", lambda v: v != "Enabled" and v.lower() == "enabled"),
        ("whitespace_variant", "ok", lambda v: v != "ok" and v.replace(" ", "").strip() == "ok"),
        ("date_edge", "2026-01-01T00:00:00Z", lambda v: datetime.strptime(v, mutators.STAMP) != datetime(2026, 1, 1)),
        ("duplicate_row", ROWS, lambda v: len(v) == 3 and any(v[i] == v[i + 1] for i in range(2))),
        ("tied_rows", ROWS, lambda v: len(v) == 3 and any(v[i]["sort_order"] == v[i + 1]["sort_order"] and v[i] != v[i + 1] for i in range(2))),
        ("oversize_list", ROWS, lambda v: len(v) in mutators.OVERSIZE_LENGTHS),
        ("group_scoped_override", ROWS, lambda v: v[-1]["unit_kind"] == "group" and v[-1]["unit"].startswith("group:")),
        ("nested_ou_override", ROWS, lambda v: len(v) == 3 and v[-1]["unit"] in CTX.units and v[-1]["value"] in ({"flag": False}, {"flag": True})),
    ],
)
def test_each_d5_mutator_changes_what_it_says(name: str, value, check) -> None:
    original = copy.deepcopy(value)
    for seed in range(20):  # a seeded choice inside a mutator must hold for every draw
        result = mutators.ALL_MUTATORS[name](random.Random(seed), value, CTX)
        assert result is not NOT_APPLICABLE and check(result), (name, seed, result)
    assert value == original  # the input is never edited in place


def test_date_edge_lands_on_the_as_of_or_a_retention_boundary() -> None:
    seen = set()
    for seed in range(200):
        moved = datetime.strptime(mutators.date_edge(random.Random(seed), "2026-01-01T00:00:00Z", CTX), mutators.STAMP).replace(tzinfo=UTC)
        offset = (AS_OF - moved).total_seconds()
        days = round(offset / 86400)
        assert days in (0, *mutators.RETENTION_DAYS, -1, 1, *(d + 1 for d in mutators.RETENTION_DAYS), *(d - 1 for d in mutators.RETENTION_DAYS))
        seen.add(days)
    assert {0, 30, 180, 365} <= seen


def test_mutators_refuse_shapes_they_cannot_change() -> None:
    rng = random.Random(1)
    assert mutators.bool_as_text(rng, "x", CTX) is NOT_APPLICABLE
    assert mutators.empty_list(rng, [], CTX) is NOT_APPLICABLE
    assert mutators.null_value(rng, None, CTX) is NOT_APPLICABLE
    assert mutators.date_edge(rng, "not a date", CTX) is NOT_APPLICABLE
    assert mutators.nested_ou_override(rng, ROWS, MutationContext(as_of=AS_OF)) is NOT_APPLICABLE
    assert mutators.apply_random(rng, 3.5, CTX, mutators.CONTAINER_MUTATORS) is None


def _drawer(gws_pools, mix=DEFAULT_MIX, boosts=(), seed=1) -> Drawer:
    return Drawer(random.Random(seed), gws_pools, CTX, mix, boosts)


def test_mix_is_about_forty_forty_twenty(gws_pools) -> None:
    drawer = _drawer(gws_pools)
    for _ in range(4000):
        drawer.pick("gws_tenant", "complete", True)
    counts = Counter(d.origin for d in drawer.draws)
    assert 0.35 < counts["pool"] / 4000 < 0.45
    assert 0.35 < counts["default"] / 4000 < 0.45 + 0.2 * 0.1  # boundary misses fall back to the default
    assert 0.16 < counts["boundary"] / 4000 < 0.21


def test_a_boost_changes_the_mix_for_its_path_only(gws_pools) -> None:
    boost = Boost("gws_tenant", "complete", Mix(0.0, 0.0, 1.0), ("bool_as_int",))
    drawer = _drawer(gws_pools, boosts=(boost,))
    assert {drawer.pick("gws_tenant", "complete", True) for _ in range(50)} == {1}
    assert {d.origin for d in drawer.draws} == {"boundary"}
    other = Counter(drawer.pick("gws_tenant", "top_unit", "ou:root") for _ in range(30))
    assert other["ou:root"] > 0  # not forced


def test_fill_walks_leaves_and_lists_and_drops_missing_fields(gws_pools) -> None:
    default = {"policies": copy.deepcopy(ROWS), "complete": True, "label": "x"}
    drawer = _drawer(gws_pools, Mix(0.0, 0.0, 1.0))
    out = drawer.fill("probe", default)
    assert out != default
    assert any(d.origin == "boundary" for d in drawer.draws)
    only_missing = _drawer(gws_pools, Mix(0.0, 0.0, 1.0), (Boost("probe", "", Mix(0.0, 0.0, 1.0), ("missing_field",)),))
    assert only_missing.fill("probe", {"a": 1, "b": {"c": 2}}) == {"b": {}}
    clean = _drawer(gws_pools, Mix(0.0, 1.0, 0.0)).fill("probe", default)
    assert clean == default


def test_clean_tenants_draw_no_boundary_mutations(gws_pools) -> None:
    spec = _spec(clean_every=5, count=200)
    models = [model.build_model(spec, i, gws_pools) for i in range(200)]
    clean = [m for m in models if m.clean]
    assert [m.index for m in clean] == list(range(0, 200, 5))
    assert not any(d["origin"] == "boundary" for m in clean for d in m.draws)
    assert any(d["origin"] == "boundary" for m in models if not m.clean for d in m.draws)


def test_gws_tenant_section_is_well_formed(gws_pools) -> None:
    spec = _spec(count=200)
    for i in range(200):
        tenant = model.build_model(spec, i, gws_pools).sections["gws_tenant"]
        units = tenant["org_units"]
        assert units["ou:root"] is None and tenant["top_unit"] == "ou:root"
        assert all(parent in units for parent in units.values() if parent is not None)


def test_generator_imports_nothing_from_the_network_or_the_tenant_side() -> None:
    banned = {"requests", "urllib", "urllib3", "http", "socket", "httpx", "aiohttp", "googleapiclient", "google", "msgraph", "msal", "azure", "tenant_bootstrap"}
    files = [*sorted((SCRIPTS / "synth_tenants" / "parity").glob("*.py")), SCRIPTS / "synth_tenants" / "spec.py", SCRIPTS / "synth-tenants.py"]
    for file in files:
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else []
            for name in names:
                top = name.split(".")[0]
                assert top not in banned and not (top == "azure_tenant_audit" and file.name != "synth-tenants.py"), (file.name, name)


def test_the_generator_and_the_engine_name_the_same_highly_privileged_roles() -> None:
    from synth_tenants.parity.m365_aad import BASELINE_ROLE_IDS

    from azure_tenant_audit.identity_controls import SCUBA_PRIVILEGED_ROLES

    assert {role_id: name for name, role_id in BASELINE_ROLE_IDS.items()} == dict(SCUBA_PRIVILEGED_ROLES)


def test_m365_boundary_draws_stay_in_the_focus_sections() -> None:
    """Microsoft 365 tenants take boundary draws in one or two focus sections only (plus any boosted section); a clean
    tenant has none, and a Google Workspace tenant keeps the per-leaf mix everywhere."""
    from synth_tenants.parity import model as pmodel
    from synth_tenants.parity.pools import load_pools
    from synth_tenants.spec import parse_parity_spec
    pmodel.load_builders()
    raw = {"family": "parity", "seed": 5, "provider": "m365", "count": 40, "as_of": "2026-11-25", "clean_every": 10,
           "mix": {"pool": 0.4, "default": 0.4, "boundary": 0.2}}
    spec = parse_parity_spec(raw)
    pools = load_pools("m365")
    focus_seen = set()
    for index in range(spec.count):
        model = pmodel.build_model(spec, index, pools)
        boundary = {d["section"] for d in model.draws if d["origin"] == "boundary"}
        assert boundary <= set(model.focus)
        if model.clean:
            assert model.focus == []
        else:
            assert 1 <= len(model.focus) <= 2
        focus_seen.update(model.focus)
    assert len(focus_seen) > 10
    boosted = parse_parity_spec({**raw, "boosts": [{"section": "SPO_tenant", "mix": [0, 0, 1]}]})
    assert "SPO_tenant" in pmodel.build_model(boosted, 1, pools).focus
    gws = parse_parity_spec({**raw, "provider": "gws"})
    assert pmodel.build_model(gws, 1, load_pools("gws")).focus == []
