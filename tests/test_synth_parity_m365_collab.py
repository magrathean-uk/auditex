"""The parity M365 collab sections (E3): SharePoint, Teams, Power Platform and Power BI, as one model with two views."""
from __future__ import annotations

import gc
import importlib
import json
import sys
import weakref
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
importlib.import_module("synth-tenants")
from synth_tenants.parity import m365_collab as collab  # noqa: E402
from synth_tenants.parity import model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

RAW = {"family": "parity", "seed": 6301, "provider": "m365", "count": 200, "as_of": "2026-11-25", "users": [10, 12]}
OWNED = ("SHAREPOINT", "TEAMS", "POWERPLATFORM", "POWERBI")
GATED = ("SPO_tenant", "meeting_policies", "tenant_id")  # the sections with a pack shape gate on both paths


@pytest.fixture(scope="module")
def m365_pools() -> pools.Pools:
    return pools.load_pools("m365")


def _spec(**changes):
    return parse_parity_spec({**RAW, **changes})


def _owned(policy_id: str) -> bool:
    return any(f".{product}." in policy_id for product in OWNED)


def _verdicts(document: dict) -> dict[str, tuple]:
    out = {}
    for record in document["policies"]:
        if _owned(record["policy_id"]):
            check = record.get("rule_precheck") or {}
            out[record["policy_id"]] = (record["reason"], check.get("cell"), check.get("reason_code"))
    return out


def test_builders_are_registered_and_deterministic(m365_pools) -> None:
    model.load_builders()
    spec = _spec()
    first = [model.build_model(spec, i, m365_pools) for i in range(12)]
    assert set(collab.SECTIONS) <= {name for m in first for name in m.sections}  # a boundary draw may drop a section
    assert {e.section for e in model.REGISTRY.entries("m365")} >= set(collab.SECTIONS)
    assert [m.line() for m in first] == [model.build_model(spec, i, m365_pools).line() for i in range(12)]
    ids = [m.sections["tenant_id"] for m in first if "tenant_id" in m.sections]
    assert len(ids) >= 6 and len(set(ids)) == len(ids)


def test_teams_sections_also_draw_from_the_teams_rule_vectors(m365_pools) -> None:
    merged = collab._with_teams(m365_pools)
    assert collab._with_teams(m365_pools) is merged
    assert merged.digest() != m365_pools.digest()
    assert merged.values("SPO_tenant", "[]") == m365_pools.values("SPO_tenant", "[]")  # only Teams sections change
    assert merged.values("meeting_policies", "[].AutoAdmittedUsers")


def test_the_merged_teams_pool_follows_additions_and_goes_away_with_its_base_pool() -> None:
    def base(*modes: str) -> pools.Pools:
        built = pools.Pools()
        for mode in modes:
            built.add("broadcast_policies", "[].BroadcastRecordingMode", mode)
        return built

    pool = base("ModeA")
    first = collab._with_teams(pool)
    pool.add("broadcast_policies", "[].BroadcastRecordingMode", "ModeA")  # already held, so not a change
    assert collab._with_teams(pool) is first
    pool.add("broadcast_policies", "[].BroadcastRecordingMode", "ModeB")
    merged, fresh = collab._with_teams(pool), collab._with_teams(base("ModeA", "ModeB"))
    assert '"ModeB"' in merged.values("broadcast_policies", "[].BroadcastRecordingMode")
    assert merged.keys() == fresh.keys() and all(merged.values(*key) == fresh.values(*key) for key in fresh.keys())
    assert collab._with_teams(pool) is merged

    released = weakref.ref(pool), weakref.ref(merged)
    del pool, merged
    gc.collect()
    assert [ref() for ref in released] == [None, None]


def test_the_recorded_pool_ids_tell_two_teams_overlays_apart(monkeypatch) -> None:
    def ids(mode: str) -> dict[str, str]:
        monkeypatch.setattr(collab, "_teams_rows", lambda: ({"broadcast_policies": [{"BroadcastRecordingMode": mode}]},))
        return model.pool_ids("m365", pools.Pools())

    first, second = ids("ModeA"), ids("ModeB")
    assert first["pool_id"] == second["pool_id"] == pools.Pools().digest()  # the tenants' own pool_id does not move
    assert first["teams_pool_id"] != second["teams_pool_id"]
    assert ids("ModeA") == first
    assert set(model.pool_ids("gws", pools.Pools())) == {"pool_id"}


def test_boundary_tenants_hit_the_collab_sections_and_the_views_never_raise(m365_pools) -> None:
    model.load_builders()
    spec = _spec()
    mutators = set()
    for index in range(80):
        built = model.build_model(spec, index, m365_pools)
        mutators.update(d["mutator"] for d in built.draws if d["mutator"] and d["section"] in collab.SECTIONS)
        json.dumps([collab.sample_view(built.sections), collab.support_sample(built.sections), collab.export_view(built.sections)])
    assert len(mutators) >= 6


def test_views_render_what_each_side_can_hold() -> None:
    sections = {
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "federation_configuration": [{"Identity": "Global", "AllowedDomains": [], "AllowFederatedUsers": True}],
        "tenant_app_settings": [collab.CERTIFICATE_AUTH_MARKER],
        "powerbi_access_denied_reason": "Power BI Admin API denied access (HTTP 401)",
        "powerbi_license_found": False,
        "app_policies": {"collection_status": "not_collected"},
        "meeting_policies": "x",
        "SPO_tenant": [{"SharingCapability": 3, "SharingDomainRestrictionMode": 1, "ODBSharingCapability": 2}],
    }
    sample = collab.sample_view(sections)
    teams = sample["teams_policy"]
    assert teams["tenantFederationConfiguration"]["value"][0]["AllowedDomains"] == "AllowAllKnownDomains"
    assert teams["tenantAppSettings"]["status"] == "skipped" and teams["tenantAppSettings"]["value"] == []
    assert "appPermissionPolicies" not in teams and "meetingPolicies" not in teams  # unreadable shapes read as absent
    assert sample["power_bi"]["accessState"]["value"] == [{"denied": True, "http_status": 401}]
    graph = sample["sharepoint_access"]["sharePointSettings"]
    assert graph == {"sharingCapability": "existingExternalUserSharingOnly", "sharingDomainRestrictionMode": "allowList"}
    assert sample["sharepoint_admin"]["tenantSettings"]["value"] == [{"ODBSharingCapability": 2}]
    support = collab.support_sample(sections)
    assert support["identity"]["organization"]["value"] == [{"id": sections["tenant_id"]}]
    assert support["licensing"]["subscribedSkus"]["value"][0]["servicePlans"] == []
    export = collab.export_view(sections)
    assert export["meeting_policies"] == "x" and "app_policies" not in export  # the export keeps what the tenant says
    assert export["scuba_config"] == {"M365Environment": "commercial"}
    assert export["teams_successful_commands"] == ["Get-Mock"] and export["powerbi_unsuccessful_commands"] == []
    assert "powerplatform_successful_commands" in export and "SharePoint_successful_commands" in export


def test_new_exports_still_record_the_teams_app_settings_read() -> None:
    export = collab.export_view({"tenant_app_settings": []})
    assert "Get-M365UnifiedTenantSettings" in export["teams_successful_commands"]


def test_clean_tenants_replay_pass_the_shape_gates_and_agree_on_both_paths(tmp_path: Path, m365_pools) -> None:
    from auditex.rule_assessment import assess_run, assess_scubagear_export
    from auditex.scubagear_export import load_export
    from azure_tenant_audit import cli

    model.load_builders()
    spec = _spec(clean_every=1)
    for index in range(8):
        built = model.build_model(spec, index, m365_pools)
        assert built.clean
        work = tmp_path / f"t{index}"
        work.mkdir()
        sample = work / "sample.json"
        sample.write_text(json.dumps({**collab.sample_view(built.sections), **collab.support_sample(built.sections)}))
        assert cli.main(["--offline", "--as-of", "2026-11-25", "--sample", str(sample), "--tenant-name", "t",
                         "--run-name", "r", "--out", str(work / "runs")]) == 0
        run = work / "runs" / "t-r"
        assert json.loads((run / "validation.json").read_text())["valid"] is True
        export = work / "export.json"
        export.write_text(json.dumps(collab.export_view(built.sections)))
        assert load_export(export).kind == "provider_export"
        ours, theirs = assess_run(run), assess_scubagear_export(export, work / "out")
        for document in (ours, theirs):
            statuses = {k: v["status"] for k, v in document["projection"]["sections"].items() if k in collab.SECTIONS}
            assert all(statuses[section] == "projected" for section in collab.SECTIONS if section in GATED), statuses
        sample_side, export_side = _verdicts(ours), _verdicts(theirs)
        assert len(sample_side) == 38  # SHAREPOINT 8, TEAMS 14, POWERPLATFORM 8, POWERBI 8
        assert sample_side == export_side, {p: (sample_side[p], export_side[p]) for p in sample_side if sample_side[p] != export_side[p]}


def test_a_row_with_a_property_in_the_wrong_type_is_export_only() -> None:
    def _held(sections):
        return collab.export_only({**sections, "powerbi_license_found": True})

    meeting = {"AllowAnonymousUsersToStartMeeting": False, "AllowCloudRecording": True,
               "AllowExternalParticipantGiveRequestControl": False, "AllowPSTNUsersToBypassLobby": False,
               "AutoAdmittedUsers": "Everyone", "Identity": "Global"}
    assert _held({"meeting_policies": [meeting]}) == []
    assert _held({"meeting_policies": [{**meeting, "AllowCloudRecording": "true"}]}) == ["meeting_policies"]
    assert _held({"meeting_policies": [{k: v for k, v in meeting.items() if k != "Identity"}]}) == [
        "meeting_policies"]
    assert _held({"powerbi_tenant_settings": [{"settingName": "PublishToWeb", "enabled": "yes"}]}) == [
        "powerbi_tenant_settings"]


def test_a_missing_power_bi_licence_fact_is_export_only() -> None:
    assert collab.export_only({"powerbi_license_found": False}) == []
    assert collab.export_only({"powerbi_tenant_settings": []}) == ["powerbi_license_found"]


def test_a_keyed_section_never_repeats_a_key() -> None:
    # F1: pooled names gave two rows one settingName; no read returns that and ScubaGear stops on an OPA conflict.
    rows = [{"SettingName": "PrivateApp", "SettingValue": "x"}, {"SettingName": "DefaultApp", "SettingValue": "All"},
            {"SettingName": "PrivateApp", "SettingValue": "None"}, {"SettingValue": "None"}]
    assert collab._keys_once("tenant_app_settings", rows) == [rows[0], rows[1], rows[3]]
    settings = [{"settingName": "Mid", "enabled": True}, {"settingName": "Mid", "enabled": False}]
    assert collab._keys_once("powerbi_tenant_settings", settings) == [settings[0]]
    assert collab._keys_once("meeting_policies", settings) == settings


def test_a_single_object_section_keeps_only_copies_of_its_first_row() -> None:
    # F1 (seed 7101 index 791): two disagreeing Get-TenantSettings rows; ScubaGear answered with conflicting rows.
    first, other = {"disableEnvironmentCreationByNonAdminUsers": False}, {"disableEnvironmentCreationByNonAdminUsers": True}
    assert collab._keys_once("environment_creation", [first, other, dict(first)]) == [first, first]
    assert collab._keys_once("environment_creation", []) == []
