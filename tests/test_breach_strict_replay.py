"""Breach sweep, M365 replay in the collector's strict shape: anything else reads not assessed, never clear."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from azure_tenant_audit import breach, cli
from azure_tenant_audit.breach.report import build_breach_sweep
from azure_tenant_audit.collectors.security import SecurityCollector
from azure_tenant_audit.normalize import build_normalized_snapshot

AS_OF = datetime(2026, 11, 29, tzinfo=UTC)
ACTIVITIES = sorted({name for rule in breach.domains.ACTIVITIES.values() for name in rule})
OTHER_COLLECTORS = ("app_consent", "app_credentials", "identity", "mailbox_forwarding", "exchange_policy",
                    "domains_hybrid", "conditional_access", "cross_tenant_access")


def _section(**over: object) -> dict:
    """A full 30-day read in the shape the security collector writes, every stream ok and empty."""
    section = {
        "value": [], "window_start": "2026-10-30T00:00:00Z", "window_end": "2026-11-29T00:00:00Z",
        "covered_start": "2026-10-30T00:00:00Z", "retention_days": 30, "retention_basis": "licence",
        "retention_limited": False, "collection_truncated": False, "breach_window_days": 30, "item_count": 0,
        "activities": [{"activity": name, "status": "ok", "item_count": 0, "collection_truncated": False}
                       for name in ACTIVITIES],
    }
    section.update(over)
    return section


def _window(section: object) -> dict:
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"security": {"breachAudits": section}})
    return next(r for r in snapshot["breach_audit_events"]["records"] if r["kind"] == "breach_audit_window")


def _replay(tmp_path: Path, section: object) -> dict:
    """The domain signal after an offline replay of ``section``, judged with the other collectors read in full."""
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"security": {"breachAudits": section, "signIns": {"value": []}}}), encoding="utf-8")
    cli.main(["--tenant-name", "ci", "--offline", "--sample", str(sample_path), "--as-of", "2026-11-29",
              "--run-name", "s", "--out", str(tmp_path / "out")])
    normalized = tmp_path / "out" / "ci-s" / "normalized"
    snapshot = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in normalized.glob("*.json")}
    ledger = snapshot["coverage_ledger"]["records"] + [
        {"collector": name, "coverage_status": "complete_exact_scope"} for name in OTHER_COLLECTORS]
    block = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger,
                               window_days=30, now=AS_OF)
    return next(row for row in block["signals"] if row["id"] == "m365.domain_federation")


def test_a_full_read_in_the_collector_shape_replays_clear(tmp_path: Path) -> None:
    assert _window(_section())["state"] == "read"
    assert _replay(tmp_path, _section())["status"] == "clear"


@pytest.mark.parametrize("section", [{"error": "Forbidden"}, {"error": "Forbidden", "value": []},
                                     _section(error="Forbidden")])
def test_an_error_only_replay_keeps_its_failure_after_sanitising(tmp_path: Path, section: dict) -> None:
    kept = breach.sanitise_audit_section(section)
    assert kept["error_class"] == breach.READ_FAILED and "error" not in kept
    row = _replay(tmp_path, section)
    assert (row["status"], row["reason"]) == ("not_assessed", breach.READ_FAILED)


def test_a_section_cut_at_its_cap_reads_partial_even_when_no_stream_says_so(tmp_path: Path) -> None:
    row = _replay(tmp_path, _section(collection_truncated=True, truncation_reason="operator_limit"))
    assert (row["status"], row["reason"]) == ("partial", "collection_truncated")


@pytest.mark.parametrize(
    "over",
    [
        {"collection_truncated": "true"},
        {"retention_limited": 1},
        {"covered_start": "garbage"},
        {"covered_start": 20261030},
        {"retention_basis": "guess"},
        {"retention_days": 0},
        {"window_start": ["2026-10-30T00:00:00Z"]},
        {"activities": {"activity": "Verify domain"}},
        {"activities": [{"activity": name, "status": ["ok"], "item_count": 0} for name in ACTIVITIES]},
        {"activities": [{"activity": name, "status": {"ok": True}, "item_count": 0} for name in ACTIVITIES]},
        {"activities": [{"activity": name, "status": "done", "item_count": 0} for name in ACTIVITIES]},
        {"activities": [{"activity": name, "status": "ok", "item_count": "0"} for name in ACTIVITIES]},
        {"activities": [{"activity": name, "status": "ok", "collection_truncated": "false"} for name in ACTIVITIES]},
        {"activities": [*({"activity": name, "status": "ok"} for name in ACTIVITIES), "Verify domain"]},
    ],
)
def test_a_section_stream_status_or_flag_not_in_the_collector_shape_reads_not_assessed(tmp_path: Path, over: dict) -> None:
    window = _window(_section(**over))
    assert (window["state"], window["reason"]) == ("not_assessed", "malformed_section")
    row = _replay(tmp_path, _section(**over))
    assert (row["status"], row["reason"]) == ("not_assessed", "malformed_section")


def test_an_unparseable_covered_start_on_a_saved_window_record_is_a_gap() -> None:
    record = {"kind": "breach_audit_window", "state": "read", "window_start": "2026-10-30T00:00:00Z",
              "window_end": "2026-11-29T00:00:00Z", "covered_start": "garbage", "retention_days": 30,
              "activities": [{"activity": name, "status": "ok"} for name in ACTIVITIES]}
    assert set(breach.domains.gaps({"breach_audit_events": {"records": [record]}}).values()) == {"invalid_covered_start"}


@pytest.mark.parametrize("skus", [[{}], [{"servicePlans": "AAD_PREMIUM"}], [{"servicePlans": [{}]}], ["AAD_PREMIUM"],
                                  [{"servicePlans": [{"servicePlanName": "EXCHANGE_S_STANDARD"}]}, {}]])
def test_an_unreadable_sku_list_is_an_unknown_licence_labelled_default(skus: list) -> None:
    licensing = {"subscribedSkus": {"value": skus}}
    assert breach.entra_licence_retention_days(licensing) is None
    extra = cli._collector_extra("security", {"licensing": licensing}, None, None)

    class _Client:
        def get_all(self, path, params=None):  # noqa: ANN001, ANN202
            return []

    section = SecurityCollector().run({"client": _Client(), "audit_logger": None, **extra}).payload["breachAudits"]
    assert (section["retention_days"], section["retention_basis"]) == (7, "default")
    assert breach.entra_licence_retention_days({"subscribedSkus": {"value": []}}) == 7


@pytest.mark.parametrize("status", ["Suspended", "Deleted", "LockedOut"])
def test_a_lapsed_premium_sku_reads_as_free_retention(status: str) -> None:
    sku = {"capabilityStatus": status,
           "servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2", "provisioningStatus": "Success"}]}
    assert breach.entra_licence_retention_days({"subscribedSkus": {"value": [sku]}}) == 7


@pytest.mark.parametrize("status", [None, "", "Enabled", "Warning"])
def test_an_active_premium_sku_reads_as_30(status: str | None) -> None:
    sku = {"servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2", "provisioningStatus": "Success"}]}
    if status is not None:
        sku["capabilityStatus"] = status
    assert breach.entra_licence_retention_days({"subscribedSkus": {"value": [sku]}}) == 30


@pytest.mark.parametrize("reverse", [False, True])
def test_active_and_lapsed_premium_skus_retain_30_days(reverse: bool) -> None:
    active = {"capabilityStatus": "Enabled", "servicePlans": [{"servicePlanName": "AAD_PREMIUM"}]}
    lapsed = {"capabilityStatus": "Suspended", "servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2"}]}
    skus = [lapsed, active] if reverse else [active, lapsed]
    assert breach.entra_licence_retention_days({"subscribedSkus": {"value": skus}}) == 30


@pytest.mark.parametrize("reverse", [False, True])
def test_lapsed_and_malformed_skus_use_conservative_default(reverse: bool) -> None:
    lapsed = {"capabilityStatus": "Suspended", "servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2"}]}
    skus = [{}, lapsed] if reverse else [lapsed, {}]
    licensing = {"subscribedSkus": {"value": skus}}
    assert breach.entra_licence_retention_days(licensing) is None
    assert breach.entra_retention_days(licensing) == 7
