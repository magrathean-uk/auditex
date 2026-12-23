"""Breach sweep foundations (B0): the catalogue, the registry, the presets and the window."""
from __future__ import annotations

import json
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import pytest

from auditex import cli as product_cli
from auditex.google_workspace.collectors import PRESETS as GOOGLE_PRESETS
from auditex.google_workspace.run import GoogleRunConfig, _selected_collectors
from azure_tenant_audit import breach
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.config import CollectorConfig
from azure_tenant_audit.presets import (
    load_collector_presets,
    resolve_collector_selection,
)
from azure_tenant_audit.rule_parameters import (
    changed_rule_parameters,
    effective_rule_parameters,
    google_rule_parameters,
    rule_parameter_gap,
)

REPO = Path(__file__).resolve().parents[1]
SAMPLE = REPO / "examples" / "sample_audit_bundle" / "endpoint_posture_result.json"
GOOGLE_SAMPLE = REPO / "examples" / "google_workspace_sample.json"
M365_PRESET = ["identity", "app_consent", "app_credentials", "conditional_access", "domains_hybrid",
               "cross_tenant_access", "mailbox_forwarding", "security", "exchange_policy"]


def _manifest(run_dir: Path) -> dict:
    return json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))


def test_the_catalogue_loads_and_covers_wave_one_and_active_wave_two_signals() -> None:
    signals = breach.catalogue()
    assert len(signals) == 15
    assert {s["provider"] for s in signals} == {"m365", "gws"}
    assert len(breach.catalogue("gws")) == 6
    assert sum(1 for s in signals if s["wave"] == 1) == 9
    rule_ids = [r for s in signals for k in ("rule_ids", "supporting_rule_ids") for r in s[k]]
    assert len(rule_ids) == len(set(rule_ids))
    assert all(breach.is_breach_rule(r) for s in signals for r in s["rule_ids"])


def test_the_catalogue_validator_refuses_repeats_and_unknown_sections() -> None:
    payload = json.loads((REPO / "configs" / "breach-signals.json").read_text(encoding="utf-8"))
    duplicate = deepcopy(payload)
    duplicate["signals"][1]["rule_ids"].append(duplicate["signals"][0]["rule_ids"][0])
    unknown = deepcopy(payload)
    unknown["signals"][0]["required_sections"].append("no_such_section")
    misnamed = deepcopy(payload)
    misnamed["signals"][0]["rule_ids"].append("ca.not_a_breach_rule")
    unanswered = deepcopy(payload)
    unanswered["signals"][0].update(rule_ids=[], supporting_rule_ids=[])
    for bad, text in ((duplicate, "repeats rule id"), (unknown, "unknown sections"), (misnamed, "does not start with"),
                      (unanswered, "no rule that answers it")):
        with pytest.raises(ValueError, match=text):
            breach.validate_catalogue(bad)


def test_an_empty_registry_raises_no_findings_and_a_registered_rule_gets_the_window(monkeypatch) -> None:
    monkeypatch.setattr(breach, "_REGISTRY", {"m365": [], "gws": []})
    now = datetime(2026, 11, 29, tzinfo=UTC)
    assert breach.run_rules({}, now=now) == []
    seen: list[tuple[datetime, int]] = []

    def rule(snapshot, *, now, window_days):
        seen.append((now, window_days))
        return [{"rule_id": "breach.example"}]

    breach.register(rule)
    breach.register(rule)
    assert breach.run_rules({}, now=now, window=7) == [{"rule_id": "breach.example"}]
    assert breach.run_rules({}, now=now) == [{"rule_id": "breach.example"}]
    assert seen == [(now, 7), (now, 30)]
    assert breach.run_rules({}, provider="gws", now=now) == []


def test_the_window_defaults_to_thirty_and_ignores_unusable_values() -> None:
    assert breach.window_days() == 30
    assert breach.window_days(14) == 14
    assert breach.window_days({"breach_window_days": 90}) == 90
    assert all(breach.window_days(bad) == 30 for bad in (0, -5, True, "7", {"breach_window_days": 0}))


def test_the_breach_sweep_presets_select_the_listed_collectors() -> None:
    presets = load_collector_presets()
    config = CollectorConfig.from_path(REPO / "configs" / "collector-definitions.json")
    available = [name for name in config.default_order if name in config.collectors]
    selected = resolve_collector_selection(
        available=available, profile_default_collectors=(), preset_name="breach-sweep", presets=presets
    )
    assert sorted(selected) == sorted(M365_PRESET)
    assert GOOGLE_PRESETS["breach-sweep"] == (
        "google_directory", "google_gmail_settings", "google_reports", "google_breach_events", "google_token_authorize_events",
    )
    google = _selected_collectors(GoogleRunConfig(tenant_name="t", out=Path("."), collector_preset="breach-sweep"))
    assert {"google_directory", "google_gmail_settings", "google_reports"} <= set(google)


def test_the_window_is_recorded_on_both_manifests_and_defaults_to_thirty(tmp_path: Path) -> None:
    assert engine_cli.main(["--offline", "--sample", str(SAMPLE), "--tenant-name", "t", "--run-name", "a",
                            "--out", str(tmp_path), "--breach-window-days", "14"]) == 0
    assert engine_cli.main(["--offline", "--sample", str(SAMPLE), "--tenant-name", "t", "--run-name", "b",
                            "--out", str(tmp_path)]) == 0
    assert _manifest(tmp_path / "t-a")["rule_parameters"]["breach_window_days"] == 14
    assert _manifest(tmp_path / "t-b")["rule_parameters"]["breach_window_days"] == 30
    google = ["google", "run", "--offline", "--sample", str(GOOGLE_SAMPLE), "--tenant-name", "g", "--out", str(tmp_path)]
    assert product_cli.main([*google, "--run-name", "a", "--breach-window-days", "7"]) in (0, 1)
    assert product_cli.main([*google, "--run-name", "b"]) in (0, 1)
    assert _manifest(tmp_path / "g-a")["rule_parameters"]["breach_window_days"] == 7
    assert _manifest(tmp_path / "g-b")["rule_parameters"]["breach_window_days"] == 30


@pytest.mark.parametrize("bad", ["0", "-1", "3651", "x"])
def test_the_window_flag_takes_a_positive_whole_number_and_no_abbreviation(bad, tmp_path, capsys) -> None:
    base = ["--offline", "--sample", str(SAMPLE), "--tenant-name", "t", "--out", str(tmp_path)]
    with pytest.raises(SystemExit) as exc:
        engine_cli.main([*base, "--breach-window-days", bad])
    assert exc.value.code == 2
    assert capsys.readouterr().err.endswith("error: invalid arguments\n")
    with pytest.raises(SystemExit) as exc:
        engine_cli.main([*base, "--breach-window", "14"])
    assert exc.value.code == 2
    assert capsys.readouterr().err.endswith("error: invalid arguments\n")
    google = product_cli._build_google_parser()
    with pytest.raises(SystemExit):
        google.parse_args(["run", "--breach-window", "14"])


def test_a_shorter_later_breach_window_is_laxer_and_a_longer_one_is_not() -> None:
    def gap(rule: str, before: object, after: object) -> str | None:
        return rule_parameter_gap(rule, {"breach_window_days": before}, {"breach_window_days": after})

    for rule in ("breach.sp_credential_added", "google.breach_super_admin_recent"):
        assert gap(rule, 30, 7) == "rule_parameters_laxer:breach_window_days"
        assert gap(rule, 30, 30) is None and gap(rule, 30, 90) is None
        assert rule_parameter_gap(rule, {"stale_sync_days": 14}, {"breach_window_days": 30}) == (
            "rule_parameters_unrecorded:breach_window_days"
        )
    # A stale window keeps its direction: larger is laxer, and a breach window never touches other rules.
    assert rule_parameter_gap("identity.stale_guest", {"stale_guest_days": 30}, {"stale_guest_days": 90}) == (
        "rule_parameters_laxer:stale_guest_days"
    )
    assert rule_parameter_gap(
        "identity.stale_guest",
        {"stale_guest_days": 30, "breach_window_days": 30},
        {"stale_guest_days": 30, "breach_window_days": 7},
    ) is None
    assert changed_rule_parameters({"breach_window_days": 30}, {"breach_window_days": 7}) == [
        {"parameter": "breach_window_days", "baseline": 30, "current": 7}
    ]
    assert effective_rule_parameters(breach_window_days=21)["breach_window_days"] == 21
    assert google_rule_parameters(stale_user_days=90, stale_device_days=90)["breach_window_days"] == 30


def test_the_ca_exclusion_breach_rule_depends_on_the_break_glass_list() -> None:
    before = {"breach_window_days": 30, "break_glass_accounts": []}
    after = {"breach_window_days": 30, "break_glass_accounts": ["excluded.admin-id"]}
    assert rule_parameter_gap("breach.ca_exclusion_recent", before, after) == "rule_parameters_changed:break_glass_accounts"
    assert rule_parameter_gap("breach.ca_exclusion_recent", before, {"breach_window_days": 30}) == (
        "rule_parameters_unrecorded:break_glass_accounts")
    assert rule_parameter_gap("breach.ca_exclusion_recent", before, dict(before)) is None
    # Breach rules that never read the list are unaffected by it.
    assert rule_parameter_gap("breach.sp_credential_added", before, after) is None
