from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex.compare import compare_runs
from auditex.mcp_server import diff_runs
from azure_tenant_audit.diffing import MalformedRunEvidence, diff_run_directories


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_diff_run_directories_reports_added_removed_and_changed(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "partial"})

    _write_json(
        run_a / "normalized" / "users.json",
        {
            "kind": "users",
            "records": [
                {"key": "user:user-1", "display_name": "Alice", "department": "Sales"},
                {"key": "user:user-2", "display_name": "Bob", "department": "IT"},
            ],
        },
    )
    _write_json(
        run_b / "normalized" / "users.json",
        {
            "kind": "users",
            "records": [
                {"key": "user:user-1", "display_name": "Alice", "department": "Finance"},
                {"key": "user:user-3", "display_name": "Charlie", "department": "IT"},
            ],
        },
    )
    _write_json(
        run_a / "normalized" / "policies.json",
        {"kind": "policies", "records": [{"key": "policy:conditionalAccessPolicies:ca-1", "display_name": "Require MFA"}]},
    )
    _write_json(
        run_b / "normalized" / "policies.json",
        {"kind": "policies", "records": [{"key": "policy:conditionalAccessPolicies:ca-1", "display_name": "Require MFA"}]},
    )

    diff = diff_run_directories(run_a, run_b)

    assert diff["summary"]["added"] == 1
    assert diff["summary"]["removed"] == 1
    assert diff["summary"]["changed"] == 1
    assert diff["run_a_info"]["run_id"] == "run-1"
    assert diff["run_b_info"]["run_id"] == "run-2"
    assert diff["compare_context"]["same_tenant"] is True
    assert diff["changes"]["users"]["added"][0]["key"] == "user:user-3"
    assert diff["changes"]["users"]["removed"][0]["key"] == "user:user-2"
    assert diff["changes"]["users"]["changed"][0]["before"]["department"] == "Sales"
    assert diff["changes"]["users"]["changed"][0]["after"]["department"] == "Finance"


def test_diff_run_directories_suppresses_volatile_timestamp_only_changes_by_default(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "ok"})
    _write_json(
        run_a / "normalized" / "devices.json",
        {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows", "last_sync": "2026-05-01T00:00:00Z"}]},
    )
    _write_json(
        run_b / "normalized" / "devices.json",
        {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows", "last_sync": "2026-05-02T00:00:00Z"}]},
    )

    diff = diff_run_directories(run_a, run_b)

    assert diff["classic"] is False
    assert diff["summary"]["changed"] == 0
    assert diff["noise_suppression"]["enabled"] is True
    assert diff["noise_suppression"]["raw_changed"] == 1
    assert diff["noise_suppression"]["suppressed_changed"] == 1
    assert diff["noise_suppression"]["suppressed_reason_counts"] == {"volatile_fields_only": 1}
    assert diff["noise_suppression"]["suppressed_path_counts"] == {"last_sync": 1}
    assert diff["changes"]["devices"]["suppressed"][0]["reason"] == "volatile_fields_only"
    assert diff["changes"]["devices"]["suppressed"][0]["changed_paths"] == ["last_sync"]


def test_diff_run_directories_suppresses_usage_report_refresh_churn_by_kind(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "ok"})
    _write_json(
        run_a / "normalized" / "usage_report_objects.json",
        {
            "kind": "usage_report_objects",
            "records": [{"key": "usage:users", "source_name": "office365ActiveUserCounts", "report_refresh_date": "2026-05-01"}],
        },
    )
    _write_json(
        run_b / "normalized" / "usage_report_objects.json",
        {
            "kind": "usage_report_objects",
            "records": [{"key": "usage:users", "source_name": "office365ActiveUserCounts", "report_refresh_date": "2026-05-02"}],
        },
    )
    _write_json(
        run_a / "normalized" / "copilot_usage_objects.json",
        {
            "kind": "copilot_usage_objects",
            "records": [{"key": "copilot:summary", "report_period": "D7", "assigned_users": 10, "active_users": 5, "created": "2026-05-01"}],
        },
    )
    _write_json(
        run_b / "normalized" / "copilot_usage_objects.json",
        {
            "kind": "copilot_usage_objects",
            "records": [{"key": "copilot:summary", "report_period": "D7", "assigned_users": 10, "active_users": 5, "created": "2026-05-02"}],
        },
    )

    diff = diff_run_directories(run_a, run_b)

    assert diff["summary"]["changed"] == 0
    assert diff["noise_suppression"]["raw_changed"] == 2
    assert diff["noise_suppression"]["suppressed_changed"] == 2
    assert diff["noise_suppression"]["suppressed_object_kinds"] == 2
    assert diff["noise_suppression"]["suppressed_path_counts"] == {"created": 1, "report_refresh_date": 1}
    assert diff["changes"]["usage_report_objects"]["suppressed"][0]["changed_paths"] == ["report_refresh_date"]
    assert diff["changes"]["copilot_usage_objects"]["suppressed"][0]["changed_paths"] == ["created"]


def test_diff_run_directories_keeps_usage_metric_changes_when_refresh_date_also_moves(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "ok"})
    _write_json(
        run_a / "normalized" / "copilot_usage_objects.json",
        {
            "kind": "copilot_usage_objects",
            "records": [{"key": "copilot:summary", "report_period": "D7", "assigned_users": 10, "active_users": 5, "created": "2026-05-01"}],
        },
    )
    _write_json(
        run_b / "normalized" / "copilot_usage_objects.json",
        {
            "kind": "copilot_usage_objects",
            "records": [{"key": "copilot:summary", "report_period": "D7", "assigned_users": 10, "active_users": 8, "created": "2026-05-02"}],
        },
    )

    diff = diff_run_directories(run_a, run_b)

    assert diff["summary"]["changed"] == 1
    assert diff["noise_suppression"]["suppressed_changed"] == 0
    assert "suppressed" not in diff["changes"]["copilot_usage_objects"]
    assert diff["changes"]["copilot_usage_objects"]["changed"][0]["after"]["active_users"] == 8


def test_diff_run_directories_classic_mode_keeps_volatile_timestamp_changes(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "ok"})
    _write_json(
        run_a / "normalized" / "devices.json",
        {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows", "last_sync": "2026-05-01T00:00:00Z"}]},
    )
    _write_json(
        run_b / "normalized" / "devices.json",
        {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows", "last_sync": "2026-05-02T00:00:00Z"}]},
    )

    diff = diff_run_directories(run_a, run_b, classic=True)

    assert diff["classic"] is True
    assert diff["summary"]["changed"] == 1
    assert diff["noise_suppression"]["enabled"] is False
    assert diff["noise_suppression"]["suppressed_changed"] == 0
    assert "suppressed" not in diff["changes"]["devices"]


def test_mcp_diff_runs_returns_summary_and_compared_files(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2"})
    _write_json(run_a / "normalized" / "devices.json", {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows"}]})
    _write_json(run_b / "normalized" / "devices.json", {"kind": "devices", "records": [{"key": "device:d1", "platform": "Windows 11"}]})

    result = diff_runs(str(run_a), str(run_b))

    assert result["summary"]["changed"] == 1
    assert "devices.json" in result["compared_files"]
    assert result["changes"]["devices"]["changed"][0]["key"] == "device:d1"
    assert "run-manifest.json" in [row["artifact_path"] for row in result["citations"]]
    assert "normalized/devices.json" in [row["artifact_path"] for row in result["citations"]]
    assert result["evidence_missing"] == []


def test_diff_run_directories_treats_matching_tenant_id_as_same_tenant(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme-a", "tenant_id": "tenant-1", "run_id": "run-1"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme-b", "tenant_id": "tenant-1", "run_id": "run-2"})
    _write_json(run_a / "normalized" / "devices.json", {"kind": "devices", "records": [{"key": "device:d1"}]})
    _write_json(run_b / "normalized" / "devices.json", {"kind": "devices", "records": [{"key": "device:d1"}]})

    result = diff_run_directories(run_a, run_b)

    assert result["compare_context"]["same_tenant"] is True


def test_diff_run_directories_blocks_cross_provider_compare(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "platform": "m365", "run_id": "run-1"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "platform": "google_workspace", "run_id": "run-2"})
    _write_json(run_a / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})
    _write_json(run_b / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})

    result = diff_run_directories(run_a, run_b)

    assert result["status"] == "blocked"
    assert result["reason"] == "same_platform_required"
    assert result["compare_context"]["same_platform"] is False
    assert result["summary"] == {"added": 0, "removed": 0, "changed": 0, "object_kinds": 0}
    assert result["citations"] == [
        {
            "artifact_path": "run-manifest.json",
            "reason": "Run identity and compare gate for both compared runs.",
        }
    ]


def test_diff_run_directories_reports_accepted_risk_state_transitions(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "partial"})
    _write_json(run_a / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})
    _write_json(run_b / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})
    _write_json(
        run_a / "reports" / "report-pack.json",
        {
            "summary": {"tenant_name": "acme"},
            "findings": [
                {
                    "id": "f1",
                    "rule_id": "x",
                    "severity": "high",
                    "title": "Known issue",
                    "status": "accepted_risk",
                    "waiver": {"expires_on": "2099-01-01", "comment": "Temporary exception"},
                }
            ],
        },
    )
    _write_json(
        run_b / "reports" / "report-pack.json",
        {
            "summary": {"tenant_name": "acme"},
            "findings": [
                {
                    "id": "f1",
                    "rule_id": "x",
                    "severity": "high",
                    "title": "Known issue",
                    "status": "open",
                }
            ],
        },
    )

    result = diff_run_directories(run_a, run_b)

    assert result["drift_summary"]["state_transition_count"] == 1
    assert result["drift_summary"]["state_transitions"][0]["from_status"] == "accepted_risk"
    assert result["drift_summary"]["state_transitions"][0]["to_status"] == "open"
    assert result["drift_summary"]["reactivated_accepted_risk_count"] == 1
    assert result["drift_summary"]["reactivated_accepted_risks"][0]["id"] == "f1"
    assert result["drift_summary"]["notification_recommended"] is True


def test_diff_run_directories_reports_stale_accepted_risk_summary(tmp_path: Path) -> None:
    run_a = tmp_path / "run-a"
    run_b = tmp_path / "run-b"
    _write_json(run_a / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-1", "overall_status": "ok"})
    _write_json(run_b / "run-manifest.json", {"tenant_name": "acme", "run_id": "run-2", "overall_status": "partial"})
    _write_json(run_a / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})
    _write_json(run_b / "normalized" / "users.json", {"kind": "users", "records": [{"key": "user:alice"}]})
    _write_json(run_a / "reports" / "report-pack.json", {"summary": {"tenant_name": "acme"}, "findings": []})
    _write_json(
        run_b / "reports" / "report-pack.json",
        {
            "summary": {"tenant_name": "acme"},
            "findings": [
                {
                    "id": "f-stale",
                    "rule_id": "stale",
                    "severity": "critical",
                    "title": "Expired waiver",
                    "status": "accepted_risk",
                    "waiver": {"expires_on": "2020-01-01", "comment": "Old exception"},
                }
            ],
        },
    )

    result = diff_run_directories(run_a, run_b)

    assert result["drift_summary"]["accepted_risk_summary"]["stale_count"] == 1
    assert result["drift_summary"]["stale_accepted_risk_count"] == 1
    assert result["drift_summary"]["stale_accepted_risks"][0]["id"] == "f-stale"
    assert result["drift_summary"]["notification_recommended"] is True


def test_changed_mfa_registration_counts_do_not_change_the_policies(tmp_path: Path) -> None:
    def write(run: Path, registered: int, state: str) -> None:
        _write_json(run / "run-manifest.json", {"tenant_name": "acme", "run_id": run.name, "overall_status": "ok"})
        mfa = {"requires_mfa": True, "mfa_enrollment_ratio": registered / 10,
               "mfa_registration": {"data": "sampled", "sampled_users": 10, "mfa_registered": registered,
                                    "mfa_not_registered": 10 - registered}}
        _write_json(run / "normalized" / "conditional_access_graph.json", {
            "kind": "conditional_access_graph",
            "records": [{"key": "p:1", "state": "enabled", "mfa_enforcement": mfa}, {"key": "p:2", "state": state, "mfa_enforcement": mfa}],
        })

    write(tmp_path / "a", 4, "enabled")
    write(tmp_path / "b", 5, "disabled")

    diff = diff_run_directories(tmp_path / "a", tmp_path / "b")

    assert [row["key"] for row in diff["changes"]["conditional_access_graph"]["changed"]] == ["p:2"]


def test_rows_of_a_collector_the_later_run_could_not_read_are_not_removed(tmp_path: Path) -> None:
    users = [{"key": f"user:{name}", "source": "identity.users"} for name in ("alice", "bob")]
    groups = [{"key": "group:ops", "source": "identity.groups"}]
    sites = [{"key": "site:hr", "source": "sharepoint.sites"}]

    def run(name: str, identity: str, **sections: list[dict]) -> Path:
        run_dir = tmp_path / name
        _write_json(run_dir / "run-manifest.json", {"tenant_name": "acme", "run_id": name})
        ledger = [{"collector": "identity", "coverage_status": identity}, {"collector": "sharepoint", "coverage_status": "complete"}]
        for kind, records in {"coverage_ledger": ledger, **sections}.items():
            _write_json(run_dir / "normalized" / f"{kind}.json", {"kind": kind, "records": records})
        return run_dir

    whole = run("whole", "complete", users=users, groups=groups, sites=sites)
    blocked = run("blocked", "blocked_permission")
    diff = diff_run_directories(whole, blocked)
    # The site is really gone: its collector completed in the later run.
    assert (diff["summary"]["added"], diff["summary"]["removed"]) == (0, 1)
    assert diff["changes"]["users"]["removed"] == [] and diff["changes"]["sites"]["removed"] == sites
    reason = "collector_blocked_permission:identity"
    assert diff["not_compared"] == [
        {"kind": "groups", "direction": "removed", "count": 1, "run_without_evidence": "current", "reason": reason},
        {"kind": "users", "direction": "removed", "count": 2, "run_without_evidence": "current", "reason": reason},
    ]
    back = diff_run_directories(blocked, whole)
    assert back["summary"]["added"] == 1
    assert {(row["direction"], row["run_without_evidence"]) for row in back["not_compared"]} == {("added", "baseline")}

    # A partial collector still answers for the sections it read whole.
    partial = run(
        "partial", "partial_success", sites=sites, users=users[:1],
        normalization_coverage=[{
            "key": "normalization:identity.users", "source": "identity.users", "source_name": "users",
            "complete": True, "collection_status": "collected",
        }],
    )
    diff = diff_run_directories(whole, partial)
    assert diff["changes"]["users"]["removed"] == users[1:]
    assert [row["kind"] for row in diff["not_compared"]] == ["groups"]


@pytest.mark.parametrize(
    ("governance", "section_status", "reason"),
    [
        ("blocked_permission", "failed", "collector_blocked_permission:identity_governance"),
        ("complete", "failed", "section_failed:identity_governance.roleEligibilitySchedules"),
        ("partial_success", "collected", None),
    ],
)
def test_effective_admin_drift_requires_eligibility_read(
    tmp_path: Path, governance: str, section_status: str, reason: str | None,
) -> None:
    source = "identity_governance.roleEligibilitySchedules"
    eligible_admins = [
        {"key": "eligible:alice", "routes": ["pim_eligible"]},
        {"key": "eligible:bob", "routes": ["via_group"], "roles": [{"group_assignment": "eligible"}]},
    ]
    direct_admin = {"key": "active:carol", "routes": ["direct_active"]}

    def write(side: str, status: str, section: str, records: list[dict]) -> Path:
        run = tmp_path / side
        _write_json(run / "run-manifest.json", {"tenant_name": "acme", "run_id": side})
        _write_json(run / "normalized" / "effective_admin_set.json", {"kind": "effective_admin_set", "records": records})
        _write_json(run / "normalized" / "coverage_ledger.json", {"records": [
            {"collector": "identity", "coverage_status": "complete"},
            {"collector": "identity_governance", "coverage_status": status},
        ]})
        _write_json(run / "normalized" / "normalization_coverage.json", {"records": [
            {"key": source, "source": source, "complete": section == "collected", "collection_status": section},
        ]})
        return run

    full = write("has-admins", "complete", "collected", [direct_admin, *eligible_admins])
    no_rows = write("no-admins", governance, section_status, [])
    for left, right, direction, side in (
        (full, no_rows, "removed", "current"), (no_rows, full, "added", "baseline"),
    ):
        delta = diff_run_directories(left, right)
        assert delta["changes"]["effective_admin_set"][direction] == ([direct_admin] if reason else [direct_admin, *eligible_admins])
        assert delta["not_compared"] == ([{
            "kind": "effective_admin_set", "count": 2, "direction": direction, "run_without_evidence": side, "reason": reason,
        }] if reason else [])


def test_comparison_refuses_unreadable_rows_but_accepts_metadata_only_artifacts(tmp_path: Path) -> None:
    before, after = tmp_path / "before", tmp_path / "after"
    for day, run in enumerate((before, after), 1):
        _write_json(run / "run-manifest.json", {"tenant_name": "acme", "run_id": run.name, "created_utc": f"2026-10-0{day}T00:00:00Z"})
        _write_json(run / "normalized" / "snapshot.json", {"tenant_name": "acme", "run_id": run.name})
    record = {"key": "user:alice"}
    _write_json(before / "normalized" / "users.json", {"records": [record]})
    current = after / "normalized" / "users.json"
    _write_json(current, {"records": [None]})

    with pytest.raises(MalformedRunEvidence, match=r"normalized/users\.json"):
        diff_run_directories(before, after)
    blocked = compare_runs([before, after])["baseline_diff"]
    assert (blocked["status"], blocked["reason"], blocked["changes"]) == ("blocked", "run_evidence_malformed:current", {})

    _write_json(current, {"records": []})
    compared = compare_runs([before, after])["baseline_diff"]
    assert compared["status"] == "ok"
    assert compared["changes"]["users"]["removed"] == [record]
