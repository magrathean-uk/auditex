from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

import pytest
from gate_support import (
    SAMPLE_COLLECTORS,
    _update_manifest,
    finding,
    offline_run,
    read_json,
    rehash,
    set_admin_set,
    set_coverage,
    write_findings,
)


def _gate(args: list[str]) -> tuple[int, str]:
    from auditex.cli import main

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        rc = main(args)
    return rc, buffer.getvalue()


def _drift(baseline: Path, current: Path, *extra: str) -> tuple[int, dict]:
    rc, output = _gate(
        ["gate-drift", "--baseline", str(baseline), "--current", str(current), "--fail-on", "high", *extra]
    )
    return rc, json.loads(output)


@pytest.fixture
def baseline_and_current(tmp_path: Path) -> tuple[Path, Path]:
    baseline = offline_run(tmp_path / "baseline", "baseline")
    current = offline_run(tmp_path / "current", "current")
    return baseline, current


def _complete_except(**overrides: str) -> dict[str, str]:
    return {name: "complete_exact_scope" for name in SAMPLE_COLLECTORS} | overrides


def test_gate_drift_help_covers_existing_findings_and_the_threshold(capsys: pytest.CaptureFixture[str]) -> None:
    from auditex.cli import main

    with pytest.raises(SystemExit) as info:
        main(["gate-drift", "--help"])
    assert info.value.code == 0
    help_text = " ".join(capsys.readouterr().out.lower().split())
    for phrase in ("at or above", "new open", "severity rises", "no longer accepted", "expired waiver", "newly assessed"):
        assert phrase in help_text


def test_gate_drift_passes_when_no_new_findings(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    findings = [finding("f1", "high")]
    write_findings(baseline, findings)
    write_findings(current, findings)

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["pass"] is True
    assert payload["status"] == "pass"
    assert payload["new_count_at_or_above_threshold"] == 0
    assert payload["collector_parity"]["lost"] == []


def test_gate_drift_fails_when_new_high_finding_appears(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [])
    write_findings(current, [finding("f1", "high"), finding("f2", "low")])

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["pass"] is False
    assert payload["status"] == "fail"
    assert payload["new_count_at_or_above_threshold"] == 1
    assert payload["new"][0]["id"] == "f1"


def test_gate_drift_classifies_resolved_findings(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "high"), finding("f2", "medium")])
    write_findings(current, [finding("f2", "medium"), finding("f3", "low")])

    rc, payload = _drift(baseline, current)

    assert payload["resolved_count"] == 1
    assert payload["new_count"] == 1
    assert payload["persisting_count"] == 1
    assert payload["not_reassessed_count"] == 0
    assert payload["resolved"][0]["id"] == "f1"
    assert rc == 0  # only a low-severity new finding, threshold is high


def test_gate_drift_fails_when_accepted_risk_reopens_above_threshold(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    waiver = {"owner": "ciso", "reason": "temporary", "expires_on": "2099-01-01", "comment": "Temporary exception"}
    write_findings(baseline, [finding("f1", "high", status="accepted_risk", waiver=waiver)])
    write_findings(current, [finding("f1", "high")])

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["pass"] is False
    assert payload["reactivated_count_at_or_above_threshold"] == 1
    assert payload["reactivated_at_or_above_threshold"][0]["id"] == "f1"
    assert payload["state_transitions"][0]["from_status"] == "accepted_risk"
    assert payload["state_transitions"][0]["to_status"] == "open"


def test_gate_drift_fails_when_current_accepted_risk_is_stale(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [])
    waiver = {"owner": "ciso", "reason": "old", "expires_on": "2020-01-01", "comment": "Old exception"}
    write_findings(current, [finding("f1", "critical", status="accepted_risk", waiver=waiver)])

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["pass"] is False
    assert payload["stale_accepted_risk_count_at_or_above_threshold"] == 1
    assert payload["stale_accepted_risks_at_or_above_threshold"][0]["id"] == "f1"
    assert payload["accepted_risk_summary"]["stale_count"] == 1


@pytest.mark.parametrize(("expires", "current_waiver", "severity", "reactivated", "stale"), [
    ("2025-12-31", None, "high", 0, 0),
    ("2026-01-01", None, "high", 1, 0),
    ("2026-01-02", None, "critical", 1, 0),
    ("2026-01-02", "2026-01-02", "critical", 0, 1),
    ("2026-01-02", "2026-01-03", "high", 0, 0),
])
def test_drift_gate_counts_an_expiry_once_using_the_baseline_evidence_day(
    baseline_and_current: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
    expires: str, current_waiver: str | None, severity: str, reactivated: int, stale: int,
) -> None:
    from auditex import gate
    from azure_tenant_audit import waivers

    class FixedDate(date):
        @classmethod
        def today(cls) -> date:
            return cls(2026, 1, 3)

    monkeypatch.setattr(gate, "date", FixedDate)
    monkeypatch.setattr(waivers, "date", FixedDate)
    baseline, current = baseline_and_current
    _update_manifest(baseline, as_of="2026-01-01T00:00:00Z")
    _update_manifest(current, as_of="2026-01-03T00:00:00Z")
    waiver = {"owner": "ciso", "reason": "temporary", "expires_on": expires}
    write_findings(baseline, [finding("f1", "high", status="accepted_risk", waiver=waiver)])
    current_finding = (finding("f1", severity, status="accepted_risk", waiver={**waiver, "expires_on": current_waiver})
                       if current_waiver else finding("f1", severity))
    write_findings(current, [current_finding])

    rc, payload = _drift(baseline, current)

    assert (rc, payload["status"]) == ((2, "fail") if reactivated or stale else (0, "pass"))
    assert payload["reactivated_count_at_or_above_threshold"] == reactivated
    assert payload["stale_accepted_risk_count_at_or_above_threshold"] == stale
    assert payload["new_count_at_or_above_threshold"] == payload["worsened_count_at_or_above_threshold"] == 0


def test_gate_drift_reports_a_new_accepted_finding_without_failing(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    waiver = {"owner": "ciso", "reason": "approved", "expires_on": "2999-01-01"}
    write_findings(baseline, [])
    write_findings(current, [finding("f1", "critical", status="accepted_risk", waiver=waiver)])

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["new_count"] == 1
    assert payload["new_count_at_or_above_threshold"] == 0
    assert payload["new_accepted_count"] == 1
    assert payload["new_accepted"][0]["id"] == "f1"


def test_gate_drift_warns_about_accepted_risk_without_accountability(
    baseline_and_current: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [])
    write_findings(current, [finding("f1", "high", status="accepted_risk", waiver={"rule_id": "rule.f1"})])

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["warnings"] == ["accepted risk f1 has no owner, reason, expires_on"]
    assert "warning: accepted risk f1 has no owner, reason, expires_on" in capsys.readouterr().err


# ---- coverage loss is not remediation -----------------------------------------------------------------


def test_gate_drift_blocks_when_the_current_run_lost_a_collector(
    baseline_and_current: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "critical", collector="teams")])
    write_findings(current, [])
    set_coverage(current, _complete_except(teams="blocked_permission"), overall_status="partial")

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["status"] == "blocked"
    assert payload["code"] == "incomplete_coverage"
    assert "blocked (incomplete_coverage)" in capsys.readouterr().err


def test_gate_drift_reports_not_reassessed_not_resolved_when_partial_is_allowed(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "critical", collector="teams"), finding("f2", "high", collector="identity")])
    write_findings(current, [])
    set_coverage(current, _complete_except(teams="blocked_permission"), overall_status="partial")

    rc, payload = _drift(baseline, current, "--allow-partial")

    assert rc == 0
    assert [row["id"] for row in payload["resolved"]] == ["f2"]
    assert payload["resolved_count"] == 1
    assert payload["not_reassessed_count"] == 1
    assert payload["not_reassessed"][0]["id"] == "f1"
    assert payload["not_reassessed"][0]["reason"] == "collector_blocked_permission"
    assert payload["collector_parity"]["lost"] == ["teams"]
    assert any("lost: teams" in warning for warning in payload["warnings"])


def test_gate_drift_blocks_when_the_current_run_did_not_run_a_baseline_collector(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "critical", collector="teams")])
    write_findings(current, [])
    set_coverage(current, {name: "complete_exact_scope" for name in SAMPLE_COLLECTORS if name != "teams"})

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["status"] == "blocked"
    assert payload["code"] == "collector_parity_lost"
    assert payload["collector_parity"]["lost"] == ["teams"]


def test_gate_drift_marks_a_collector_that_was_not_run_as_not_reassessed(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "critical", collector="teams")])
    write_findings(current, [])
    set_coverage(current, {name: "complete_exact_scope" for name in SAMPLE_COLLECTORS if name != "teams"})

    rc, payload = _drift(baseline, current, "--allow-partial")

    assert rc == 0
    assert payload["resolved_count"] == 0
    assert payload["not_reassessed"][0]["reason"] == "collector_not_run"


def test_gate_drift_does_not_resolve_a_finding_whose_collector_is_unknown(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    unattributed = finding("f1", "high")
    unattributed.pop("collector")
    write_findings(baseline, [unattributed])
    write_findings(current, [])

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["resolved_count"] == 0
    assert payload["not_reassessed"][0]["reason"] == "collector_unknown"


@pytest.mark.parametrize("side", ["baseline", "current"])
@pytest.mark.parametrize("allow_partial", [False, True])
def test_gate_drift_still_blocks_when_no_collector_completed_on_either_side(
    baseline_and_current: tuple[Path, Path], side: str, allow_partial: bool,
) -> None:
    baseline, current = baseline_and_current
    target = baseline if side == "baseline" else current
    set_coverage(target, {name: "failed_runtime" for name in SAMPLE_COLLECTORS}, overall_status="partial")

    rc, payload = _drift(baseline, current, *(("--allow-partial",) if allow_partial else ()))

    assert (rc, payload["status"], payload["code"]) == (2, "blocked", "no_completed_collectors")
    assert side in payload["reason"] and payload["coverage"]["completed_collectors"] == []


def test_gate_drift_needs_allow_partial_for_incomplete_baseline(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    set_coverage(baseline, _complete_except(teams="blocked_permission"), overall_status="partial")

    rc, blocked = _drift(baseline, current)
    assert (rc, blocked["status"], blocked["code"]) == (2, "blocked", "incomplete_coverage")
    assert "baseline" in blocked["reason"]
    rc, allowed = _drift(baseline, current, "--allow-partial")
    assert (rc, allowed["status"]) == (0, "pass")
    assert any("baseline run is partial" in warning for warning in allowed["warnings"])


def test_gate_drift_passes_new_collectors_without_flagging_parity(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    set_coverage(baseline, {"identity": "complete_exact_scope"})
    set_coverage(current, _complete_except())

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["collector_parity"]["lost"] == []
    assert payload["collector_parity"]["gained"] == ["intune", "security", "teams"]


# ---- fail closed on missing, empty, unreadable or invalid input -------------------------------------


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_gate_drift_blocks_on_a_missing_run(
    baseline_and_current: tuple[Path, Path], tmp_path: Path, side: str
) -> None:
    baseline, current = baseline_and_current
    missing = tmp_path / "missing"
    rc, payload = _drift(missing if side == "baseline" else baseline, missing if side == "current" else current)

    assert rc == 2
    assert payload["status"] == "blocked"
    assert payload["code"] == "run_dir_missing"
    assert side in payload["reason"]


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_gate_drift_blocks_on_an_empty_run_directory(
    baseline_and_current: tuple[Path, Path], tmp_path: Path, side: str
) -> None:
    baseline, current = baseline_and_current
    empty = tmp_path / "empty"
    empty.mkdir()

    rc, payload = _drift(empty if side == "baseline" else baseline, empty if side == "current" else current)

    assert rc == 2
    assert payload["code"] == "missing_manifest"


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_gate_drift_blocks_on_an_invalid_contract(baseline_and_current: tuple[Path, Path], side: str) -> None:
    baseline, current = baseline_and_current
    broken = finding("f1", "low")
    broken["evidence_refs"] = []
    write_findings(baseline if side == "baseline" else current, [broken])

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["code"] == "contract_invalid"
    assert side in payload["reason"]


@pytest.mark.parametrize("side", ["baseline", "current"])
def test_gate_drift_blocks_on_an_unreadable_findings_file(baseline_and_current: tuple[Path, Path], side: str) -> None:
    baseline, current = baseline_and_current
    target = baseline if side == "baseline" else current
    (target / "findings").mkdir(exist_ok=True)
    (target / "findings" / "findings.json").write_text("", encoding="utf-8")
    rehash(target)  # isolate the findings check from the hash manifest check, which would block first

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["code"] == "unreadable_findings"


def test_gate_drift_blocks_on_a_tenant_mismatch(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    manifest = read_json(current / "run-manifest.json")
    manifest["tenant_name"] = "someone-else"
    (current / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    rc, payload = _drift(baseline, current)

    assert rc == 2
    assert payload["status"] == "blocked"
    assert payload["code"] == "tenant_guard"


def _mfa_finding() -> dict:
    # The finding's own collector is auth_methods; the rule also reads role assignments from identity.
    return finding(
        "identity:global_admin_mfa_not_registered:u1",
        "critical",
        rule_id="identity.global_admin_mfa_not_registered",
        collector="auth_methods",
    )


def test_gate_drift_does_not_resolve_a_finding_when_another_collector_its_rule_reads_was_blocked(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [_mfa_finding()])
    write_findings(current, [])
    set_coverage(baseline, {"auth_methods": "complete_exact_scope", "identity": "complete_exact_scope"})
    set_coverage(current, {"auth_methods": "complete_exact_scope", "identity": "blocked_permission"}, overall_status="partial")

    rc, payload = _drift(baseline, current, "--allow-partial")

    assert rc == 0
    assert payload["resolved_count"] == 0
    assert [row["id"] for row in payload["not_reassessed"]] == ["identity:global_admin_mfa_not_registered:u1"]
    assert payload["not_reassessed"][0]["reason"] == "rule_collector_blocked_permission:identity"


def test_gate_drift_resolves_the_same_finding_when_every_collector_its_rule_reads_completed(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [_mfa_finding()])
    write_findings(current, [])
    both = {"auth_methods": "complete_exact_scope", "identity": "complete_exact_scope"}
    set_coverage(baseline, both)
    set_coverage(current, both)
    set_admin_set(current)

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["resolved_count"] == 1
    assert payload["not_reassessed"] == []


def test_gate_drift_does_not_resolve_a_finding_when_the_administrator_set_became_unknown(
    baseline_and_current: tuple[Path, Path],
) -> None:
    baseline, current = baseline_and_current
    singleton = finding("identity:global_admin_singleton", "high", rule_id="identity.global_admin_singleton")
    write_findings(baseline, [singleton])
    write_findings(current, [])
    both = {"auth_methods": "complete_exact_scope", "identity": "complete_exact_scope"}
    set_coverage(baseline, both)
    set_coverage(current, both)
    set_admin_set(current, "unknown", ("role_eligibility_schedules_absent",))

    rc, payload = _drift(baseline, current)

    assert rc == 0
    assert payload["resolved_count"] == 0
    assert [row["id"] for row in payload["not_reassessed"]] == ["identity:global_admin_singleton"]
    assert payload["not_reassessed"][0]["reason"] == "rule_inputs:admin_set_unknown:role_eligibility_schedules_absent"


def test_gate_drift_reports_a_rule_collector_that_was_not_run_at_all(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [_mfa_finding()])
    write_findings(current, [])
    set_coverage(baseline, {"auth_methods": "complete_exact_scope", "identity": "complete_exact_scope"})
    set_coverage(current, {"auth_methods": "complete_exact_scope"})

    rc, payload = _drift(baseline, current, "--allow-partial")

    assert rc == 0
    assert payload["not_reassessed"][0]["reason"] == "rule_collector_not_run:identity"


def test_gate_drift_blocks_swapped_runs_one_run_twice_and_an_undated_run(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(current, [finding("f1", "high")])
    assert _drift(baseline, current)[1]["status"] == "fail"

    for older, newer in ((current, baseline), (baseline, baseline)):
        rc, payload = _drift(older, newer)
        assert (rc, payload["status"], payload["code"]) == (2, "blocked", "run_order_invalid")

    manifest = read_json(current / "run-manifest.json")
    manifest["created_utc"] = "soon"
    (current / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    rehash(current)
    assert _drift(baseline, current)[1]["code"] == "run_order_invalid"


def test_gate_drift_orders_a_resumed_run_by_its_last_session(baseline_and_current: tuple[Path, Path]) -> None:
    baseline, current = baseline_and_current
    write_findings(baseline, [finding("f1", "high")])
    write_findings(current, [])
    for run_dir, dates in ((baseline, {"created_utc": "2026-12-01T00:00:00Z"}),
                           (current, {"created_utc": "2026-11-10T00:00:00Z", "resumed_utc": "2026-12-23T00:00:00Z"})):
        manifest = {**read_json(run_dir / "run-manifest.json"), **dates}
        (run_dir / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        rehash(run_dir)

    _, payload = _drift(baseline, current)
    assert payload["resolved_count"] == 0
    assert [(row["id"], row["reason"]) for row in payload["not_reassessed"]] == [("f1", "run_evidence_overlaps")]

    swapped = _drift(current, baseline)[1]
    assert swapped["code"] == "run_order_invalid" and swapped["baseline_resumed_utc"] == "2026-12-23T00:00:00+00:00"


def test_gate_drift_does_not_fail_on_a_rule_the_baseline_release_did_not_have(
    baseline_and_current: tuple[Path, Path],
    monkeypatch,
) -> None:
    from azure_tenant_audit import rule_parameters

    baseline, current = baseline_and_current
    rule_id = "dns_posture.dmarc_multiple_records"
    write_findings(current, [finding("f1", "high", rule_id=rule_id)])
    assert _drift(baseline, current)[1]["new_count_at_or_above_threshold"] == 1

    manifest = read_json(baseline / "run-manifest.json")
    assert rule_id in manifest["rule_ids"] and manifest["product_version"]
    manifest["product_version"] = "1.0.0"
    manifest["rule_ids"].remove(rule_id)
    (baseline / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    rehash(baseline)

    conversions = []
    real_rule_ids = rule_parameters._rule_ids

    def record_rule_ids(value):
        conversions.append(value["run_id"])
        return real_rule_ids(value)

    monkeypatch.setattr(rule_parameters, "_rule_ids", record_rule_ids)
    rc, payload = _drift(baseline, current)
    assert rc == 0 and payload["new"] == []
    assert conversions == [manifest["run_id"], read_json(current / "run-manifest.json")["run_id"]]
    assert [(row["id"], row["reason"]) for row in payload["newly_assessed"]] == [("f1", "rule_not_in_baseline")]
    assert any("different Auditex versions" in text for text in payload["warnings"])
    assert any("newly_assessed" in text for text in payload["warnings"])


@pytest.mark.parametrize(("catalogue", "withheld", "new", "assessed"), [
    (("a", "b", "c", "d"), (), ("a", "b", "c", "d"), ()),
    (("a", "c"), (), ("a", "c"), ("b", "d")),
    (("legacy",), (), (), ("a", "b", "c", "d")),
    (("a", "c"), ("a",), ("c",), ("b", "d", "a")),
])
def test_drift_gate_keeps_order_and_counts_when_partitioning_newly_assessed_findings(
    baseline_and_current: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
    catalogue: tuple[str, ...], withheld: tuple[str, ...], new: tuple[str, ...], assessed: tuple[str, ...],
) -> None:
    from auditex import gate

    baseline, current = baseline_and_current
    all_keys = ("a", "b", "c", "d")
    _update_manifest(baseline, rule_ids=[f"rule.{key}" for key in catalogue])
    _update_manifest(current, rule_ids=[f"rule.{key}" for key in all_keys])
    write_findings(current, [finding(key, "high") for key in all_keys])
    monkeypatch.setattr(gate, "hidden_by_plans", lambda _sections, row: "policy_plans_not_cached" if row["id"] in withheld else None)

    rc, payload = _drift(baseline, current)

    assert (rc, payload["status"]) == ((2, "fail") if new else (0, "pass"))
    assert (payload["new_count"], payload["newly_assessed_count"]) == (len(new), len(assessed))
    assert [row["id"] for row in payload["new"]] == list(new)
    assert [(row["id"], row["reason"]) for row in payload["newly_assessed"]] == [
        (key, "rule_inputs:policy_plans_not_cached" if key in withheld else "rule_not_in_baseline") for key in assessed
    ]
    assert any("were withheld in the baseline" in warning for warning in payload["warnings"]) is bool(withheld)
    assert any("come from rules the baseline" in warning for warning in payload["warnings"]) is bool(set(assessed) - set(withheld))
