"""GWS Policy API settings for the parity generator (slice E4): the table, the rows, the raw view, the replay."""
from __future__ import annotations

import importlib
import json
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
synth = importlib.import_module("synth-tenants")
from synth_tenants.parity import gws_settings as gs  # noqa: E402
from synth_tenants.parity import model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

from auditex.cli import main  # noqa: E402

SAMPLE = ROOT / "examples" / "google_workspace_sample.json"
SMALL = json.loads((SCRIPTS / "synth_tenants" / "specs" / "parity-small.json").read_text())["specs"]
SPEC = parse_parity_spec(next(s for s in SMALL if s["provider"] == "gws"))
UNIT = re.compile(r"ou:[^/\s]+(/group:[^/\s]+)?")


@pytest.fixture(scope="module")
def gws_pools() -> pools.Pools:
    model.load_builders()
    return pools.load_pools("gws")


def _tenant(gws_pools, index):
    return model.build_model(SPEC, index, gws_pools)


def test_table_covers_the_vectors_and_every_clean_value_is_what_the_collector_reads() -> None:
    from auditex.google_workspace.collectors import policy_problems
    from azure_tenant_audit.data_minimisation import (
        minimise_policy_settings,
        minimise_policy_value,
    )
    from azure_tenant_audit.google_policy_schema import POLICY_VALUE_SCHEMAS

    table = gs.setting_table()
    engine_types = {"settings/" + name: name.replace(".", "_") for name in POLICY_VALUE_SCHEMAS}
    assert len(table) >= 80 and all(engine_types[gs.section_type(name)] == name for name in table)
    for section, pool in table.items():
        assert pool.values() and pool.defaults()
        for value in pool.values():
            raw = gs._raw_value(section, value, "t")
            item = {"policyQuery": {"orgUnit": "orgUnits/root-ou", "sortOrder": 1}, "type": "ADMIN",
                    "setting": {"type": gs.section_type(section), "value": raw}}
            assert not policy_problems((minimise_policy_settings([item]) or [item])[0]), (section, value)
            if section == "gmail_spam_override_lists":  # the raw row adds the description the collector drops again
                assert minimise_policy_value(gs.section_type(section), raw) == value, (section, value)
            elif section != "gmail_email_address_lists":  # raw address lists are summarised, by design
                assert minimise_policy_value(gs.section_type(section), raw) == raw, (section, value)


def test_tenants_are_deterministic_and_rows_are_well_formed(gws_pools) -> None:
    for index in range(30):
        tenant = _tenant(gws_pools, index)
        assert tenant.line() == _tenant(gws_pools, index).line()
        section = tenant.sections["gws_policies"]
        read = {d["mutator"] for d in tenant.draws if d["section"] == "gws_policies" and d["path"] == "read"}
        if read & {"not_collected", "read_failed"}:
            continue  # the read-level draws, checked in test_read_level_draws_render_and_replay_as_the_model
        units = {"ou:root", *tenant.sections["gws_tenant"]["org_units"]}
        assert section["complete"] is True and section["policies"]
        for row in section["policies"]:
            assert row["section"] in gs.setting_table() and UNIT.fullmatch(row["unit"])
            assert row["unit"].split("/")[0] in units or row["unit"] in gs.UNPLACED_UNITS and "unplaced_unit" in read
            assert row["unit_kind"] == ("group" if "/group:" in row["unit"] else "org_unit")
            if gs.malformed(row):
                assert "malformed_value" in read
            elif tenant.clean:
                assert isinstance(row["sort_order"], int) and 1 <= row["sort_order"] <= 3
    clean = [t for t in (_tenant(gws_pools, i) for i in range(0, 30, 5)) if t.clean]
    assert len(clean) == 6 and not any(d["origin"] == "boundary" for t in clean for d in t.draws)


def test_realistic_and_boundary_shapes_are_reached(gws_pools) -> None:
    mutators, group_rows, nested, absent = set(), 0, 0, 0
    for index in range(100):
        tenant = _tenant(gws_pools, index)
        rows = tenant.sections["gws_policies"].get("policies", [])
        mutators |= {d["mutator"] for d in tenant.draws if d["section"] == "gws_policies" and d["origin"] == "boundary"}
        group_rows += any(r["unit_kind"] == "group" for r in rows)
        nested += any(r["unit_kind"] == "org_unit" and r["unit"] != "ou:root" for r in rows)
        absent += len({r["section"] for r in rows}) < len(gs.setting_table())
    # a tie, a duplicate row or an oversize copy repeats a scope, which Google never returns: those draws are dropped
    assert {"empty_list", "unusable_value", "leaf_mutation", "unusual_rank"} <= mutators
    row_level = {d["mutator"] for index in range(100) for d in _tenant(gws_pools, index).draws
                 if d["section"] == "gws_policies" and d["origin"] == "boundary" and "." not in d["path"]}
    assert not {"tied_rows", "duplicate_row", "oversize_list"} & row_level  # a value's own list is not a row
    assert group_rows > 20 and nested > 50 and absent > 80  # defaults are left implicit, not written out


def test_address_lists_are_rendered_with_their_names_and_counts() -> None:
    from azure_tenant_audit.data_minimisation import minimise_policy_value

    value = {"emailAddressList": [{"id": "l1", "entry_count": 5, "domain_entry_count": 2},
                                  {"id": "l2", "entry_count": 0, "domain_entry_count": 0}]}
    raw = gs._raw_value("gmail_email_address_lists", value, "t")
    assert all(isinstance(entry["name"], str) and entry["name"] for entry in raw["emailAddressList"])
    assert minimise_policy_value("settings/gmail.email_address_lists", raw) == value
    spam = {"spamOverride": [{"ruleId": "o1", "bypassSenderAllowlist": ["l7", "l8"]}]}
    rows = [gs._row("ou:root", "org_unit", "gmail_spam_override_lists", 1, spam)]
    gs._resolve_references(rows)
    listed = next(r for r in rows if r["section"] == "gmail_email_address_lists")["value"]["emailAddressList"]
    assert [e["id"] for e in listed] == ["l7", "l8"]


def test_spam_overrides_carry_the_description_the_upstream_parser_reads() -> None:
    value = {"spamOverride": [{"ruleId": "o1", "bypassSelectedSenders": True, "bypassSenderAllowlist": ["l1"]},
                              {"ruleId": "o2", "description": "kept"}]}
    raw = gs._raw_value("gmail_spam_override_lists", value, "salt")
    assert [r["description"] for r in raw["spamOverride"]] == ["Override o1", "kept"]
    assert "description" not in value["spamOverride"][0]  # the model row is untouched: rules never read it


def _settings_sample(tenant, index):
    sample = json.loads(SAMPLE.read_text())
    # This settings-only fixture replaces the sample's OU tree, so its unrelated base users belong at the root.
    for user in sample["google_directory"]["users"]["value"]:
        user["orgUnitPath"] = "/"
    return gs.apply_to_sample(sample, tenant.sections, seed_text=f"{SPEC.seed}:{index}")


def test_settings_sample_places_base_users_in_the_generated_tree(gws_pools) -> None:
    sample = _settings_sample(_tenant(gws_pools, 0), 0)
    paths = [row["orgUnitPath"] for row in sample["google_directory"]["users"]["value"]]
    assert paths == ["/", "/", "/", "/"]


def _replay(tmp_path, gws_pools, index):
    from scuba_parity import assess

    tenant = _tenant(gws_pools, index)
    sample = _settings_sample(tenant, index)
    path = tmp_path / f"s{index}.json"
    path.write_text(json.dumps(sample))
    out = tmp_path / f"r{index}"
    code = main(["google", "run", "--offline", "--as-of", "2026-11-25", "--sample", str(path), "--domain",
                 "example.com", "--tenant-name", "ci", "--run-name", "g", "--out", str(out)])
    run = out / "ci-g"
    assert json.loads((run / "validation.json").read_text())["valid"]
    return tenant, code, assess, run


def test_small_spec_tenants_replay_to_valid_bundles(tmp_path, gws_pools) -> None:
    catalogue = json.loads((ROOT / "configs" / "scuba-gws-policy-sections.json").read_text())["policies"]
    settings_only = [pid for pid, entry in catalogue.items() if set(entry["sections"]) <= {"gws_tenant", "gws_policies"}]
    assert len(settings_only) > 100
    for index in (0, 5, 1, 2, 3):
        tenant, code, assess, run = _replay(tmp_path, gws_pools, index)
        if tenant.clean:
            # The tenant section's ``complete`` is drawn by the core; a rendered sample cannot carry it (the read derives it).
            sections = {**tenant.sections, "gws_tenant": {**tenant.sections["gws_tenant"], "complete": True}}
            expected, _ = assess.gws_reference(run)
            assert code == 0
            assert {pid: v for pid, v in assess.assess_gws_sections(sections).items() if pid in settings_only} == {
                pid: v for pid, v in expected.items() if pid in settings_only}, index
        else:
            assert code in (0, 1)  # 1 is a partial run: the sample holds rows the collector refuses, as designed


# --- gated: the pinned upstream checkout and the driver venv (the same variables as the driver tests) ---------


def _upstream():
    checkout, venv = os.getenv("AUDITEX_TEST_SCUBAGOGGLES"), os.getenv("AUDITEX_TEST_SCUBAGOGGLES_VENV")
    opa = os.getenv("AUDITEX_TEST_OPA")
    if not (checkout and venv and opa):
        pytest.skip("set AUDITEX_TEST_SCUBAGOGGLES, AUDITEX_TEST_SCUBAGOGGLES_VENV and AUDITEX_TEST_OPA")
    from scuba_parity import goggles_driver as driver

    driver.verify_checkout(Path(checkout))
    return driver, Path(checkout), driver.venv_python(Path(venv)), Path(opa)


def test_small_spec_tenants_run_through_the_driver_without_errors(gws_pools) -> None:
    driver, checkout, python, opa = _upstream()
    samples = [_settings_sample(_tenant(gws_pools, i), i) for i in range(SPEC.count)]
    providers = driver.run_providers(samples, checkout=checkout, python=python)
    assert [p.get("driver_error") for p in providers] == [None] * SPEC.count
    for index, provider in enumerate(providers):  # only a read-level draw (a failed read, a malformed row) may warn
        read = {d["mutator"] for d in _tenant(gws_pools, index).draws if d["path"] == "read"}
        assert read or provider["unsuccessful_calls"] == [] and provider["driver_warnings"] == [], index
    policy_ids = json.loads((ROOT / "configs" / "scuba-gws-value-rules.json").read_text())["policy_ids"]
    for index, tenant_rows in enumerate(driver.evaluate_rego(opa, checkout, providers[:20])):
        found = sorted(r["PolicyId"] for rows in tenant_rows.values() for r in rows)
        if {d["mutator"] for d in _tenant(gws_pools, index).draws if d["path"] == "read"}:
            assert set(found) <= set(policy_ids)  # a malformed row can leave upstream without a test row (its Error)
        else:
            assert found == sorted(policy_ids), index


def test_boundary_draws_carry_only_shapes_the_api_returns(gws_pools) -> None:
    """H2: no leaf is padded, in another case or one of the generator's junk tokens, in the model or in the raw rows."""
    seen = 0
    for index in range(SPEC.count):
        section = _tenant(gws_pools, index).sections["gws_policies"]
        for row in section.get("policies", []):
            if gs.malformed(row) or row["value"] == {"serviceState": gs.UNRECOGNISED}:
                continue  # the projection's valueless entry or unrecognised state; the raw row holds the bad value
            assert gs.setting_table()[row["section"]].api_shape(row["value"]), (index, row["section"], row["value"])
            seen += 1
        by_scope: dict[tuple[str, str, str], int] = {}
        for row in section.get("policies", []):  # Google returns one policy per setting type, unit and rank
            if row["section"] == gs.ALERTS:
                continue  # one policy per system alert rule, all at one scope (the list reducer; the met vector's rows)
            key =(row["section"], row["unit"], repr(row["sort_order"]))
            by_scope[key] = by_scope.get(key, 0) + 1
        assert max(by_scope.values(), default=1) == 1, (index, [k for k, n in by_scope.items() if n > 1])
    assert seen
    assert not gs._api_shape({"serviceState": "unknown"}) and not gs._api_shape({"serviceState": "\tENABLED"})  # noqa: SLF001
    assert not gs._api_shape({"allowedIpAddresses": ["\t192.0.2.1"]})  # noqa: SLF001
    assert gs._api_shape({"serviceState": "ENABLED"}) and gs._api_shape({"enabled": True, "seconds": "3600s"})  # noqa: SLF001
    pool = gs.setting_table()["security_two_step_verification_enforcement_factor"]
    assert not pool.api_shape({"allowedSignInFactorSet": "PASSKEY_ULTRA"})  # a token only a refusal vector uses


def test_an_identifier_with_inner_whitespace_is_no_api_value() -> None:
    # F1 lane B (seed 7102 index 9810): an address-list id "l 2" the reader drops as no opaque reference.
    assert gs._plain_leaf("id", "l2") and gs._plain_leaf("ruleId", "o1")
    for bad in ("l 2", " l2", "l2\n", "l\t2"):
        assert not gs._plain_leaf("id", bad), bad
    assert gs._plain_leaf("displayName", "Sales team") and not gs._plain_leaf("displayName", " Sales")


def test_read_level_draws_render_and_replay_as_the_model(gws_pools) -> None:
    """Each read-level draw (absent, failed, unplaced rows, malformed rows) renders as the collector writes it, and the
    offline replay of that sample answers every policy as the model's sections do (lane B)."""
    from scuba_parity import assess
    from scuba_parity.sweep import module_renderer, offline_verdicts

    from azure_tenant_audit.value_rules.gws.catalogue import row_for
    render = module_renderer("gws")
    full = parse_parity_spec(next(s for s in json.loads(
        (SCRIPTS / "synth_tenants" / "specs" / "parity-full.json").read_text())["specs"] if s["provider"] == "gws"))
    first: dict[str, int] = {}
    for index in range(3000):
        tenant = model.build_model(full, index, gws_pools)
        for draw in tenant.draws:
            if draw["section"] == "gws_policies" and draw["path"] == "read":
                first.setdefault(draw["mutator"], index)
        if len(first) == 4:
            break
    assert set(first) == {"not_collected", "read_failed", "unplaced_unit", "malformed_value"}
    for mutator, index in sorted(first.items()):
        tenant = model.build_model(full, index, gws_pools)
        views = render(tenant)
        policies = views.sample.get("google_policies")
        if mutator == "not_collected":
            assert policies is None
        elif mutator == "read_failed":
            assert policies["policySettings"]["error_class"] == "insufficient_permissions"
        elif mutator == "unplaced_unit":
            listed = {row["orgUnitId"].removeprefix("id:") for row in views.sample["google_directory"]["orgUnits"]["value"]}
            assert any(row["policyQuery"]["orgUnit"].removeprefix("orgUnits/") in {"gone", "moved"} - listed
                       for row in policies["policySettings"]["value"])
        ours = assess.assess_gws_sections(tenant.sections)
        theirs = offline_verdicts("gws", views.sample, full.as_of, views.domain)
        assert theirs.keys() == ours.keys(), mutator
        # What only the export view holds (``export_only``) is not in the sample, so its policies can answer differently.
        assert [policy for policy in ours if ours[policy] != theirs[policy]
                and not set(row_for(policy)["sections"]) & set(views.export_only)] == [], mutator
