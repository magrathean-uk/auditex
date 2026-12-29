from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex import cli as auditex_cli
from auditex.rules import list_rule_inventory
from azure_tenant_audit import cli


def test_parser_accepts_collector_preset() -> None:
    args = cli.build_parser().parse_args(
        [
            "--tenant-name",
            "acme",
            "--offline",
            "--collector-preset",
            "identity-only",
        ]
    )

    assert args.collector_preset == "identity-only"


def test_collector_preset_resolves_before_profile_defaults(tmp_path: Path) -> None:
    from azure_tenant_audit.presets import (
        load_collector_presets,
        resolve_collector_selection,
    )

    preset_path = tmp_path / "collector-presets.json"
    preset_path.write_text(
        json.dumps(
            {
                "presets": {
                    "identity-only": {
                        "description": "Identity only",
                        "include": ["identity", "security"],
                        "exclude": ["security"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    presets = load_collector_presets(preset_path)
    resolved = resolve_collector_selection(
        available=["identity", "security", "sharepoint"],
        profile_default_collectors=("sharepoint",),
        preset_name="identity-only",
        presets=presets,
    )

    assert resolved == ["identity"]


def test_explicit_collectors_override_preset(tmp_path: Path) -> None:
    from azure_tenant_audit.presets import (
        load_collector_presets,
        resolve_collector_selection,
    )

    preset_path = tmp_path / "collector-presets.json"
    preset_path.write_text(
        json.dumps({"presets": {"identity-only": {"include": ["identity"]}}}),
        encoding="utf-8",
    )

    presets = load_collector_presets(preset_path)
    resolved = resolve_collector_selection(
        available=["identity", "security", "sharepoint"],
        profile_default_collectors=("sharepoint",),
        preset_name="identity-only",
        presets=presets,
        explicit_collectors=["security"],
        excluded_collectors=["sharepoint"],
    )

    assert resolved == ["security"]


@pytest.mark.parametrize("option", ["--collectors", "--exclude"])
def test_an_unknown_collector_name_stops_the_plan(tmp_path: Path, option: str) -> None:
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.run import build_live_run_plan

    args = cli.build_parser().parse_args([option, "identity,conditional_acess"])
    with pytest.raises(ValueError, match=f"{option}: conditional_acess"):
        build_live_run_plan(args, output_dir=tmp_path, permission_hints={},
                            collector_config=CollectorConfig.from_path(Path("configs/collector-definitions.json")))


@pytest.mark.parametrize("extra", [
    ["--since", "yesterday"], ["--since", "2026-10-02", "--until", "2026-10-01"], ["--since", "2999-01-01"],
    ["--tenant-name", "Contoso/UK"], ["--run-name", "a/b"], ["--config", "missing.json"], ["--env", "missing.env"],
], ids=" ".join)
def test_an_unusable_option_ends_with_a_message_and_exit_2_before_a_run_folder_exists(
    tmp_path: Path, monkeypatch, caplog, extra: list[str]
) -> None:
    from support import FAKE_CERTIFICATE_ARGS, use_fake_certificate

    use_fake_certificate(monkeypatch)
    code = cli.main(["--tenant-name", "acme", "--tenant-id", "t-1", "--client-id", "app", *FAKE_CERTIFICATE_ARGS,
                     "--collectors", "identity", "--out", str(tmp_path / "out"), *extra])

    assert code == 2 and [record for record in caplog.records if record.levelname == "ERROR"]
    assert not list((tmp_path / "out").glob("*"))


def test_audit_collectors_gives_way_to_a_typed_preset_and_is_named_when_it_decides(monkeypatch, caplog) -> None:
    monkeypatch.setenv("AUDIT_COLLECTORS", "identity,teams")
    typed = cli.apply_run_defaults(cli.build_parser().parse_args(["--collector-preset", "full"]))
    with caplog.at_level("INFO"):
        plain = cli.apply_run_defaults(cli.build_parser().parse_args([]))

    assert typed.collectors is None and plain.collectors == "identity,teams"
    assert "AUDIT_COLLECTORS: identity,teams" in caplog.text


def test_rule_inventory_lists_sorted_rows(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "auditex.cli.list_rule_inventory",
        lambda **_: [
            {"name": "zeta.rule", "tags": ["security"]},
            {"name": "alpha.rule", "tags": ["identity"]},
        ],
    )

    rc = auditex_cli.main(["rules", "inventory"])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["name"] for row in payload["rules"]] == ["alpha.rule", "zeta.rule"]


def test_rule_inventory_filters_by_tag(monkeypatch, capsys) -> None:
    fixtures = [
        {"name": "zeta.rule", "tags": ["security", "identity"]},
        {"name": "excluded.rule", "tags": ["security"]},
        {"name": "alpha.rule", "tags": ["identity"]},
    ]
    monkeypatch.setattr(
        "auditex.rules._all_rule_rows",
        lambda _path: fixtures,
    )

    rc = auditex_cli.main(["rules", "inventory", "--tag", "identity"])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rules"] == [fixtures[2], fixtures[0]]


def test_collector_exclusions_are_built_once_per_selection(monkeypatch) -> None:
    from azure_tenant_audit import presets

    calls = []

    def observed_set(values):
        calls.append(tuple(values))
        return set(values)

    monkeypatch.setattr(presets, "set", observed_set, raising=False)
    monkeypatch.setattr(presets, "load_collector_presets", lambda: {
        "sample": {"include": ["c", "a", "b"], "exclude": ["b"]},
    })

    assert presets.preset_collectors("sample") == ["c", "a"]
    assert calls == [("b",)]

    calls.clear()
    assert presets.resolve_collector_selection(
        available=["a", "b", "c"], profile_default_collectors=("c", "b", "a", "c"), excluded_collectors=["b"],
    ) == ["c", "a"]
    assert calls == [("a", "b", "c"), ("b",)]


def test_rule_inventory_lists_generated_m365_and_google_rules() -> None:
    rows = list_rule_inventory()
    by_name = {row["name"]: row for row in rows}

    m365 = by_name["identity.global_admin_mfa_not_registered"]
    google = by_name["google.admin_2sv_not_enforced"]

    assert m365["platform"] == "m365"
    assert m365["product_family"] == "identity"
    assert m365["framework_mappings"]["cis_m365_v7"]
    assert "m365.identity" in m365["packs"]
    assert google["platform"] == "google_workspace"
    assert google["product_family"] == "identity"
    assert google["framework_mappings"]["google_workspace_baseline"] == ["identity.2sv"]


def test_inventory_decodes_custom_rules_and_pack_membership_from_one_read(tmp_path, monkeypatch) -> None:
    path = tmp_path / "packs.json"
    first = {
        "rules": [{"name": "z.rule", "tags": ["one"], "license_tiers": ["f3"]},
                  {"name": "a.rule", "tags": ["two"], "license_tiers": ["all"]}],
        "packs": [{"name": "initial", "rules": ["a.rule", "z.rule"]}],
    }
    second = {
        "rules": [{"name": "a.rule", "tags": ["later"], "license_tiers": ["all"]}],
        "packs": [{"name": "updated", "rules": ["a.rule"]}],
    }
    path.write_text(json.dumps(first), encoding="utf-8")
    reads = []
    read = Path.read_text

    def changing_read(file, *args, **kwargs):
        data = read(file, *args, **kwargs)
        if file == path:
            reads.append(file)
            if len(reads) == 1:
                path.write_text(json.dumps(second), encoding="utf-8")
        return data

    monkeypatch.setattr(Path, "read_text", changing_read)
    initial = list_rule_inventory(path=path, license_tier="f3")
    assert [(row["name"], row["tags"], row["packs"]) for row in initial] == [
        ("a.rule", ["two"], ["initial"]), ("z.rule", ["one"], ["initial"]),
    ]
    assert reads == [path]
    (updated,) = list_rule_inventory(path=path)
    assert (updated["name"], updated["tags"], updated["packs"]) == ("a.rule", ["later"], ["updated"])
    assert reads == [path, path]
    assert not list_rule_inventory(path=tmp_path / "missing.json")


def test_framework_mappings_normalize_each_entry_once(monkeypatch) -> None:
    from auditex import rules

    conversions = []
    normalize = rules._string_list

    def record(items):
        conversions.append(items)
        return normalize(items)

    monkeypatch.setattr(rules, "_string_list", record)
    source = {"null": None, "nonlist": "text", "empty": [], "repeats": ["b", "a", "b"], "mixed": ["", None, 7, "a"]}
    assert rules._framework_mappings(None) == {}
    assert rules._framework_mappings(source) == {"repeats": ["a", "b"], "mixed": ["", "7", "a"]}
    assert conversions == list(source.values())


def test_rule_inventory_includes_operator_metadata_for_m365_and_google() -> None:
    rows = list_rule_inventory()
    by_name = {row["name"]: row for row in rows}

    m365 = by_name["identity.global_admin_mfa_not_registered"]
    google = by_name["google.gmail_external_forwarding"]

    assert m365["risk_rating"] == "critical"
    assert "phishing-resistant MFA" in m365["remediation"]
    assert m365["expected_value"]
    assert google["risk_rating"] == "high"
    assert google["description"] == "A mailbox forwards incoming mail to an external address."
    assert "Disable unapproved forwarding" in google["remediation"]
    assert google["expected_value"]


def test_google_rule_inventory_has_specific_metadata_for_every_rule() -> None:
    rows = list_rule_inventory(platform="google_workspace")

    assert rows
    for row in rows:
        assert row["description"] != "Google Workspace evidence is outside the approved audit baseline."
        assert row["risk_rating"] in {"low", "medium", "high", "critical"}
        assert row["remediation"]
        assert row["expected_value"]


def test_rule_inventory_filters_by_platform_and_product_family() -> None:
    rows = list_rule_inventory(platform="google_workspace", product_family="gmail")

    assert rows
    assert {row["platform"] for row in rows} == {"google_workspace"}
    assert {row["product_family"] for row in rows} == {"gmail"}
    assert "google.gmail_external_forwarding" in {row["name"] for row in rows}


def test_power_platform_opt_in_selects_disabled_collectors_without_extending_defaults(tmp_path):
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.presets import load_collector_presets
    from azure_tenant_audit.profiles import get_profile
    from azure_tenant_audit.run import build_live_run_plan

    config = CollectorConfig.from_path(Path("configs/collector-definitions.json"))
    presets = load_collector_presets()
    optional = {"power_platform", "power_bi"}
    assert all(config.collectors[name].enabled is False for name in optional)
    assert presets["power-platform"]["plane"] == "inventory"
    for name, preset in presets.items():
        if name != "power-platform":
            assert optional.isdisjoint(preset["include"]), name
    assert optional.isdisjoint(get_profile("global-reader").default_collectors)

    def plan(extra):
        args = cli.build_parser().parse_args(["--tenant-name", "constructed", *extra])
        return build_live_run_plan(args, output_dir=tmp_path, collector_config=config,
                                   permission_hints={}, collector_presets=presets)

    selected = plan(["--collector-preset", "power-platform", "--plane", "inventory"])
    assert selected.selected_collectors == ["identity", "licensing", "power_platform", "power_bi"]
    assert selected.execution_plane == "inventory"
    assert optional.isdisjoint(plan([]).selected_collectors)
    assert optional.isdisjoint(plan(["--collector-preset", "full"]).selected_collectors)


def test_default_workload_selection_and_unchanged_presets(tmp_path):
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.presets import load_collector_presets
    from azure_tenant_audit.profiles import PROFILES
    from azure_tenant_audit.run import build_live_run_plan

    config = CollectorConfig.from_path(Path("configs/collector-definitions.json"))
    presets = load_collector_presets()
    baseline = "identity app_consent security conditional_access defender service_health auth_methods reports_usage external_identity consent_policy domains_hybrid licensing identity_governance intune sharepoint onedrive_posture teams".split()
    assert list(PROFILES["auto"].default_collectors) == baseline + ["exchange_policy", "dns_posture"]
    reader = baseline[:15] + ["sharepoint_access"] + baseline[15:]
    # M08: the reader profile and the full preset select the Teams admin policies for app-mode runs.
    assert list(PROFILES["global-reader"].default_collectors) == reader + ["teams_policy", "exchange_policy", "dns_posture"]
    # Preset order is run order: the mailbox sweep is last, so a run that is stopped loses the least.
    assert presets["full"]["include"] == reader + [
        "teams_policy", "exchange_policy", "dns_posture",
        "directory_relationships", "cross_tenant_access", "app_credentials", "intune_depth", "mailbox_forwarding",
    ]
    # The preset is called full: it left out five collectors that are not opt-in.
    assert set(presets["full"]["include"]) == {name for name, item in config.collectors.items() if item.enabled}
    assert list(PROFILES["app-readonly-full"].default_collectors) == "identity app_consent security conditional_access defender service_health auth_methods reports_usage external_identity consent_policy domains_hybrid licensing identity_governance intune intune_depth sharepoint sharepoint_access onedrive_posture teams teams_policy purview ediscovery exchange_policy dns_posture".split()
    assert presets["config-only"]["include"] == "identity app_consent conditional_access auth_methods external_identity consent_policy domains_hybrid licensing identity_governance sharepoint teams".split()
    assert presets["power-platform"]["include"] == ["identity", "licensing", "power_platform", "power_bi"]
    unchanged = {
        "security-reader": "identity app_consent security conditional_access defender auth_methods identity_governance",
        "reports-reader": "identity security service_health reports_usage",
        # DEC-108 D2: the CLI for Microsoft 365 exchange collector is retired; Exchange is read by exchange_policy.
        "exchange-reader": "exchange_policy security identity",
        "intune-reader": "intune intune_depth",
    }
    for profile, expected in unchanged.items():
        assert list(PROFILES[profile].default_collectors) == expected.split()
    for name in ("exchange_policy", "dns_posture"):
        assert config.collectors[name].enabled is True
    for profile in ("auto", "global-reader", "app-readonly-full"):
        args = cli.build_parser().parse_args(["--auditor-profile", profile])
        plan = build_live_run_plan(args, output_dir=tmp_path, collector_config=config, permission_hints={}, collector_presets=presets)
        assert {"exchange_policy", "dns_posture"} <= set(plan.selected_collectors)
        assert ("teams_policy" in plan.selected_collectors) is (profile != "auto")


def test_deselect_default_workloads_in_both_clis(tmp_path, monkeypatch):
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.presets import load_collector_presets
    from azure_tenant_audit.run import build_live_run_plan

    config = CollectorConfig.from_path(Path("configs/collector-definitions.json"))
    captured = []
    monkeypatch.setattr(auditex_cli, "tenant_audit_main", lambda argv: captured.append(cli.build_parser().parse_args(argv)) or 0)
    for entrypoint in ("engine", "product"):
        for extra, absent in (
            (["--exclude", "exchange_policy"], {"exchange_policy"}),
            (["--exclude", "dns_posture"], {"dns_posture"}),
            (["--collector-preset", "full", "--exclude", "exchange_policy,dns_posture"], {"exchange_policy", "dns_posture"}),
            (["--collectors", "identity,conditional_access"], {"exchange_policy", "dns_posture"}),
            (["--collector-preset", "config-only"], {"exchange_policy", "dns_posture"}),
        ):
            if entrypoint == "product":
                assert auditex_cli.main(["run", *extra]) == 0
                args = captured[-1]
            else:
                args = cli.build_parser().parse_args(extra)
            plan = build_live_run_plan(args, output_dir=tmp_path, collector_config=config, permission_hints={}, collector_presets=load_collector_presets())
            assert absent.isdisjoint(plan.selected_collectors)
            if extra == ["--exclude", "exchange_policy"]:
                assert "dns_posture" in plan.selected_collectors
            if extra == ["--exclude", "dns_posture"]:
                assert "exchange_policy" in plan.selected_collectors


@pytest.mark.parametrize("selection", [["--auditor-profile", "global-reader"], ["--collector-preset", "full"],
                                       ["--auditor-profile", "global-reader", "--collector-preset", "full"]])
def test_app_mode_reader_and_full_selection_includes_teams_policy(tmp_path, selection):
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.presets import load_collector_presets
    from azure_tenant_audit.run import build_live_run_plan

    config = CollectorConfig.from_path(Path("configs/collector-definitions.json"))
    certificate = ["--certificate-path", "constructed.pem", "--certificate-thumbprint", "A" * 40]
    args = cli.build_parser().parse_args(["--tenant-name", "constructed", *certificate, *selection])
    plan = build_live_run_plan(args, output_dir=tmp_path, collector_config=config, permission_hints={},
                               collector_presets=load_collector_presets())
    assert {"teams_policy", "exchange_policy", "dns_posture"} <= set(plan.selected_collectors)
