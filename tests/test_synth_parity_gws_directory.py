"""E5: the GWS directory, DNS, SSO and setting-event sections of the parity tenant model and their raw view."""
from __future__ import annotations

import copy
import importlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from synth_tenants import gws as legacy_gws  # noqa: E402
from synth_tenants.parity import gws_directory, gws_events, gws_settings, model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec, parse_spec  # noqa: E402

AS_OF = "2026-11-25"
SECTIONS = ("gws_directory", "gws_admins", "gws_sso", "gws_dns", "gws_setting_events")
ADMIN_SIGN_IN = "GWS.COMMONCONTROLS.6.1v1"


def _spec(count: int, mix=(0.4, 0.4, 0.2), **extra):
    return parse_parity_spec({"family": "parity", "seed": 6102, "provider": "gws", "count": count, "as_of": AS_OF,
                              "users": [10, 12], "mix": list(mix), **extra})


@pytest.fixture(scope="module")
def gws_pools() -> pools.Pools:
    model.load_builders()
    return pools.load_pools("gws")


@pytest.fixture(scope="module")
def base_sample() -> dict:
    """A clean synthetic Workspace sample: every collector the offline path wants, our sections replaced per tenant."""
    spec = parse_spec({"seed": 7, "provider": "gws", "count": 1, "as_of": AS_OF, "users": [10, 12], "variants": ["clean"]},
                      legacy_gws.signal_ids(), legacy_gws.trap_names())
    sample = legacy_gws.build_tenant(spec, 0)[1]["sample.json"]
    sample["google_directory"].pop("oauthGrants"), sample["google_directory"].pop("oauthGrantsErrors")
    sample["google_groups_settings"] = {"groupSettings": {"value": []}}
    sample["google_gmail_settings"] = {"mailboxSettings": {"value": []}}
    sample["google_devices"] = {"mobileDevices": {"value": []}, "chromeosDevices": {"value": []}}
    sample["google_reports"] = {"loginActivities": {"value": []}, "adminActivities": {"value": []}}
    return sample


def sample_of(base: dict, sections: dict) -> dict:
    sample = copy.deepcopy(base)
    for fragment in (gws_directory.render_directory(sections), gws_events.render_events(sections)):
        for key, value in fragment.items():
            sample[key].update(value) if key == "google_directory" else sample.__setitem__(key, value)
    units = sample["google_directory"]["orgUnits"]  # the policy rows (E4) name these units by the same ids
    sample = gws_settings.apply_to_sample(sample, sections, seed_text="directory")
    sample["google_directory"]["orgUnits"] = units
    return sample


def test_sections_are_deterministic_and_consistent(gws_pools) -> None:
    spec = _spec(60)
    first = [model.build_model(spec, i, gws_pools) for i in range(spec.count)]
    assert [m.line() for m in first] == [model.build_model(spec, i, gws_pools).line() for i in range(spec.count)]
    for tenant in first:
        sections = tenant.sections
        assert set(SECTIONS) <= set(sections)
        units, groups = set(sections["gws_tenant"]["org_units"]), set(sections["gws_directory"]["groups"])
        admins = sections["gws_admins"]  # a section can be unread: then it holds only its marker
        users = [row["user"] for row in admins.get("privileged", [])]
        assert len(users) == len(set(users)) and admins.get("super_admin_count", 0) <= len(users)
        assert all(row["org_unit"] in units and set(row["groups"]) <= groups for row in admins.get("privileged", []))
        targets = [row["target"] for row in sections["gws_sso"].get("assignments", [])]
        assert len(targets) == len(set(targets)) and set(targets) <= units | groups
        assert {e["unit"] for e in sections["gws_setting_events"].get("events", [])} <= units | groups | {None}
        names = [gws_directory.org_unit_name(sections, unit) for unit in units]
        assert len({n.casefold() for n in names}) == len(names)


def test_directory_and_events_render_to_raw_rows_both_readers_can_join(gws_pools) -> None:
    spec = _spec(40)
    for i in range(spec.count):
        sections = model.build_model(spec, i, gws_pools).sections
        raw = gws_directory.render_directory(sections)
        directory = raw["google_directory"]
        units = {row["orgUnitId"]: row for row in directory["orgUnits"]["value"]}
        assert len(units) == len(sections["gws_tenant"]["org_units"])  # the top unit is listed too
        assert all(row["parentOrgUnitId"] in units for row in units.values() if row["orgUnitPath"] != "/")
        group_emails = {g["email"] for g in directory["groups"]["value"]}
        if "value" in directory["groupMembers"]:
            assert {m["groupEmail"] for m in directory["groupMembers"]["value"]} <= group_emails
        names = {row["name"] for row in units.values()}
        for activity in gws_events.render_events(sections)["google_setting_events"]["settingEvents"].get("value", []):
            for parameter in activity["events"][0]["parameters"]:
                if parameter["name"] == "ORG_UNIT_NAME":
                    assert parameter["value"] in names
                if parameter["name"] == "GROUP_EMAIL":
                    assert parameter["value"] in group_emails


def test_sso_modes_are_ones_the_api_returns(gws_pools) -> None:
    """T6: pooled vector spellings (re-cased, look-alike, SSO_MODE_UNSPECIFIED) are not API shapes; an enum name this
    pin does not know still is."""
    spec, seen = _spec(400, mix=(0.6, 0.1, 0.3)), set()
    for i in range(spec.count):
        sso = model.build_model(spec, i, gws_pools).sections["gws_sso"]
        seen.update(row["sso_mode"] for row in sso.get("assignments", []))
    assert seen and all(gws_directory.API_SSO_MODE.fullmatch(mode) for mode in seen)
    assert "SSO_MODE_UNSPECIFIED" not in seen


def test_event_vocabulary_matches_the_shipped_one() -> None:
    sys.path.insert(0, str(ROOT / "src"))
    collectors = importlib.import_module("auditex.google_workspace.collectors")
    shipped = collectors._event_value_fields()
    assert set(gws_events.SETTINGS) <= set(shipped)
    for setting, values in gws_events.SETTINGS.items():
        if all(value.startswith("[") for value in values):  # a list setting: every listed category is shipped
            values = {item.strip() for value in values for item in value[1:-1].split(",") if item.strip()}
        assert set(values) <= shipped[setting][0]
    assert {gws_events.CHANGE, gws_events.DELETE, gws_events.TOGGLE} <= set(collectors.SCUBA_ADMIN_EVENTS)


def test_every_setting_event_carries_its_services_application_name(gws_pools) -> None:
    """Upstream routes setting events by APPLICATION_NAME (provider.py:1041-1051): none means it sees no event (H1)."""
    sys.path.insert(0, str(ROOT / "src"))
    collectors = importlib.import_module("auditex.google_workspace.collectors")
    assert set(gws_events.APPLICATIONS) == set(gws_events.SETTINGS)
    assert all(collectors._scuba_application_allowed(v) for v in gws_events.APPLICATIONS.values())
    spec, seen = _spec(60), 0
    for i in range(spec.count):
        sections = model.build_model(spec, i, gws_pools).sections
        for event in sections["gws_setting_events"].get("events", []):
            if event["event"] == gws_events.TOGGLE:
                assert event["application"] is None
            else:
                assert event["application"] == gws_events.APPLICATIONS[event["setting"]]
        for activity in gws_events.render_events(sections)["google_setting_events"]["settingEvents"].get("value", []):
            for item in activity["events"]:
                names = {p["name"]: p["value"] for p in item["parameters"]}
                if item["name"] == gws_events.TOGGLE:
                    assert "APPLICATION_NAME" not in names
                else:
                    assert names["APPLICATION_NAME"] == gws_events.APPLICATIONS[names["SETTING_NAME"]]
                    seen += 1
    assert seen


@pytest.mark.parametrize("mix", [(0.0, 1.0, 0.0), (0.5, 0.5, 0.0)])
def test_offline_path_agrees_with_the_model_sections(gws_pools, base_sample, tmp_path, mix) -> None:
    """Lane B for this slice: the raw view replays offline, and our path answers each policy the model's sections decide
    as the rules answer the model's own sections. Defaults give valid bundles; pooled draws may reach more than five
    super admins, which the engine's own sprawl finding cannot cite (reported, not asserted here)."""
    sys.path.insert(0, str(ROOT / "src"))
    from auditex import cli
    assess = importlib.import_module("scuba_parity.assess")
    spec = _spec(8, mix=mix)
    for i in range(spec.count):
        tenant = model.build_model(spec, i, gws_pools)
        sample = tmp_path / f"s{i}.json"
        sample.write_text(json.dumps(sample_of(base_sample, tenant.sections)), encoding="utf-8")
        cli.main(["google", "run", "--offline", "--as-of", AS_OF, "--sample", str(sample), "--domain",
                  tenant.sections["gws_directory"]["domain"], "--tenant-name", "x", "--run-name", f"r{i}", "--out", str(tmp_path)])
        run = tmp_path / f"x-r{i}"
        if mix[0] == 0.0:
            assert json.loads((run / "validation.json").read_text())["valid"] is True
        ours, _ = assess.gws_reference(run)
        ruled = assess.assess_gws_sections({k: tenant.sections[k] for k in assess.GWS_SECTIONS if k in tenant.sections})
        decided = {k for k, v in ruled.items() if v["reason_code"] != "required_evidence_section_not_collected"}
        assert len(decided) > 30
        assert ADMIN_SIGN_IN in decided
        assert {k: ours[k] for k in decided} == {k: ruled[k] for k in decided}


@pytest.mark.parametrize("complete", [True, False])
def test_group_targeted_sign_in_abstains_when_memberships_are_missing(gws_pools, base_sample, tmp_path, complete) -> None:
    from auditex import cli

    assess = importlib.import_module("scuba_parity.assess")
    tenant = model.build_model(_spec(1, mix=(0.0, 1.0, 0.0)), 0, gws_pools)
    sections = tenant.sections
    sections["gws_directory"]["groups"].append("group:witness")
    sections["gws_admins"] = {"complete": True, "super_admin_count": 1, "memberships_complete": complete,
                              "privileged": [{"user": "p1", "org_unit": "ou:root", "groups": ["group:witness"]}]}
    sections["gws_sso"] = {"complete": True, "assignments": [{"target": "group:witness", "sso_mode": "SAML_SSO"}]}
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps(sample_of(base_sample, sections)), encoding="utf-8")
    code = cli.main(["google", "run", "--offline", "--as-of", AS_OF, "--sample", str(sample), "--domain",
                     sections["gws_directory"]["domain"], "--tenant-name", "x", "--run-name", "r", "--out", str(tmp_path)])
    assert code == (0 if complete else 1)
    replayed, projected = assess.gws_reference(tmp_path / "x-r")
    assert projected["gws_admins"]["memberships_complete"] is complete
    expected = ({"verdict": "not_met", "reason_code": "admin_uses_external_sso"} if complete else
                {"verdict": "not_assessed", "reason_code": "data_unavailable_membership_incomplete"})
    assert replayed[ADMIN_SIGN_IN] == assess.assess_gws_sections(sections, policies=[ADMIN_SIGN_IN])[ADMIN_SIGN_IN] == expected


def test_upstream_reads_the_rendered_tenants_without_driver_errors(gws_pools, base_sample) -> None:
    checkout, venv = os.getenv("AUDITEX_TEST_SCUBAGOGGLES"), os.getenv("AUDITEX_TEST_SCUBAGOGGLES_VENV")
    opa = os.getenv("AUDITEX_TEST_OPA")
    if not (checkout and venv and opa):
        pytest.skip("set AUDITEX_TEST_SCUBAGOGGLES, AUDITEX_TEST_SCUBAGOGGLES_VENV and AUDITEX_TEST_OPA")
    driver = importlib.import_module("scuba_parity.goggles_driver")
    spec = _spec(20)
    models = [model.build_model(spec, i, gws_pools) for i in range(spec.count)]
    providers = driver.run_providers([sample_of(base_sample, m.sections) for m in models], checkout=Path(checkout),
                                     python=driver.venv_python(Path(venv)))
    assert [p.get("driver_error") for p in providers] == [None] * spec.count
    for m, provider in zip(models, providers, strict=True):  # an unsuccessful call only where the sample shows a failed read
        sample = sample_of(base_sample, m.sections)
        failed = any(isinstance(item, dict) and "error_class" in item
                     for section in sample.values() if isinstance(section, dict) for item in section.values())
        assert failed or provider["unsuccessful_calls"] == [], m.index
    policy_ids = sorted(json.loads((ROOT / "configs/scuba-gws-value-rules.json").read_text())["policy_ids"])
    opa_path, rows = Path(opa), None
    try:
        rows = driver.evaluate_rego(opa_path, Path(checkout), providers)
    except RuntimeError as error:  # one tenant makes upstream's Rego fail, which fails its whole batch
        assert "eval_conflict_error" in str(error), error
    tied = {i for i, m in enumerate(models) if _has_tie(m.sections["gws_setting_events"].get("events", []))}
    assert rows is not None or tied  # an upstream conflict is only ever a tie at the latest instant
    for i, provider in enumerate(providers):
        try:
            tenant_rows = rows[i] if rows is not None else driver.evaluate_rego(opa_path, Path(checkout), [provider])[0]
        except RuntimeError as error:
            assert i in tied and "eval_conflict_error" in str(error), (i, error)
            continue
        found = sorted(r["PolicyId"] for product in tenant_rows.values() for r in product)
        if any(d["path"] == "read" and d["mutator"] == "malformed_value" for d in models[i].draws):
            assert set(found) <= set(policy_ids)  # a malformed policy row can leave upstream without a test row
        else:
            assert found == policy_ids, i


def _has_tie(events: list[dict]) -> bool:
    """Two events of one setting at one unit at one instant: upstream's ``GetLastEvent`` then has two answers."""
    seen = [(e["setting"], e["unit"], e["time"]) for e in events]
    return len(seen) != len(set(seen))


def test_dns_rows_match_what_the_collector_writes(gws_pools) -> None:
    """An inherited DMARC row copies its parent's records; a row whose resolver failed holds no records at all."""
    spec = _spec(300, mix=(0.3, 0.3, 0.4))
    inherited = errored = 0
    for i in range(spec.count):
        dns = model.build_model(spec, i, gws_pools).sections["gws_dns"]
        rows = dns.get("domains")
        if not isinstance(rows, list):
            continue
        parent = next((r for r in rows if r.get("domain") and not r["dmarc"]["inherited"] and not r["alias"]), None)
        for row in rows:
            if row["resolver_error"] is True:
                errored += 1
                assert row["dmarc"]["records"] == [] and all(
                    not v for v in row.get("dkim", {}).get("selectors", {}).values()) and not row.get("spf", {}).get("records")
            elif row["dmarc"]["inherited"] and parent is not None:
                inherited += 1
                assert row["dmarc"]["records"] == parent["dmarc"]["records"]
    assert inherited and errored


def test_settle_dns_rows_blanks_failed_reads_before_the_parent_is_copied() -> None:
    def row(name, dmarc, **extra):
        return {"domain": name, "alias": False, "resolver_error": False, "spf": {"records": ["v=spf1 -all"]},
                "dkim": {"selectors": {"google": ["k"]}}, "dmarc": {"query_name": f"_dmarc.{name}", "inherited": False,
                                                                    "records": dmarc}, **extra}
    parent = row("a.example", ["v=DMARC1; p=none"], resolver_error=True)
    child = row("b.example", ["v=DMARC1; p=reject"])
    child["dmarc"]["inherited"] = True
    gws_directory.settle_dns_rows([parent, child], "a.example")
    assert parent["spf"]["records"] == [] and parent["dkim"]["selectors"] == {"google": []}
    assert child["dmarc"]["records"] == [] and child["spf"]["records"]
