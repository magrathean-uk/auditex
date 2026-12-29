from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from auditex.compare import compare_run_directories, compare_runs
from auditex.evidence_db import build_run_evidence_index


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_run(
    root: Path,
    *,
    tenant_name: str,
    run_id: str,
    created_utc: str,
    status: str,
    collector_name: str,
    normalized_name: str,
    records: list[dict],
) -> Path:
    run_dir = root / run_id
    _write_json(
        run_dir / "run-manifest.json",
        {
            "tenant_name": tenant_name,
            "run_id": run_id,
            "created_utc": created_utc,
            "overall_status": status,
        },
    )
    _write_json(
        run_dir / "summary.json",
        {
            "collectors": [
                {
                    "name": collector_name,
                    "status": status,
                    "item_count": len(records),
                    "message": f"{collector_name} done",
                }
            ]
        },
    )
    _write_json(run_dir / "normalized" / f"{normalized_name}.json", {"kind": normalized_name, "records": records})
    return run_dir


def test_compare_run_directories_builds_multi_run_aggregation(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[
            {"key": "user:1", "display_name": "Alice", "department": "Sales"},
            {"key": "user:2", "display_name": "Bob", "department": "IT"},
        ],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="partial",
        collector_name="users",
        normalized_name="users",
        records=[
            {"key": "user:1", "display_name": "Alice", "department": "Finance"},
            {"key": "user:3", "display_name": "Charlie", "department": "IT"},
        ],
    )
    run_c = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-c",
        created_utc="2026-04-03T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[
            {"key": "user:1", "display_name": "Alice", "department": "Finance"},
            {"key": "user:3", "display_name": "Charlie", "department": "Operations"},
        ],
    )

    result = compare_run_directories([run_a, run_b, run_c])

    assert [item["run_id"] for item in result["runs"]] == ["run-a", "run-b", "run-c"]
    assert [item["run_id"] for item in result["timeline"]] == ["run-a", "run-b", "run-c"]
    assert result["compare_context"]["same_tenant"] is True
    assert len(result["adjacent_diffs"]) == 2
    assert result["adjacent_diffs"][0]["left_run"]["run_id"] == "run-a"
    assert result["adjacent_diffs"][0]["right_run"]["run_id"] == "run-b"
    assert result["adjacent_diffs"][0]["compare_context"]["same_tenant"] is True
    assert result["baseline_diff"]["left_run"]["run_id"] == "run-a"
    assert result["baseline_diff"]["right_run"]["run_id"] == "run-c"
    assert result["baseline_diff"]["summary"]["changed"] == 1
    assert result["adjacent_diffs"][0]["summary"]["added"] == 1
    assert result["adjacent_diffs"][0]["summary"]["removed"] == 1
    assert result["adjacent_diffs"][0]["summary"]["changed"] == 1


def test_compare_run_directories_blocks_cross_tenant_compare(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="other",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )

    result = compare_run_directories([run_a, run_b])

    assert result["compare_context"]["same_tenant"] is False
    assert result["baseline_diff"]["status"] == "blocked"
    assert result["baseline_diff"]["reason"] == "same_tenant_required"
    assert result["adjacent_diffs"][0]["status"] == "blocked"
    assert result["adjacent_diffs"][0]["reason"] == "same_tenant_required"


def test_compare_runs_can_allow_cross_tenant(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="other",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )

    result = compare_runs([str(run_a), str(run_b)], allow_cross_tenant=True)

    assert result["compare_context"]["same_tenant"] is False
    assert result["baseline_diff"]["status"] == "ok"


def test_matching_display_name_cannot_override_conflicting_tenant_ids(tmp_path: Path) -> None:
    runs = []
    for index, tenant_id in enumerate(("tenant-a", "tenant-b"), 1):
        run_dir = _write_run(
            tmp_path,
            tenant_name="Same customer label",
            run_id=f"run-{index}",
            created_utc=f"2026-04-0{index}T00:00:00Z",
            status="ok",
            collector_name="users",
            normalized_name="users",
            records=[],
        )
        manifest_path = run_dir / "run-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["tenant_id"] = tenant_id
        _write_json(manifest_path, manifest)
        runs.append(run_dir)

    blocked = compare_runs(runs)
    assert blocked["compare_context"]["same_tenant"] is False
    assert blocked["baseline_diff"]["status"] == "blocked"
    assert blocked["baseline_diff"]["compare_context"]["same_tenant"] is False
    assert blocked["adjacent_diffs"][0]["compare_context"]["same_tenant"] is False

    explicitly_allowed = compare_runs(runs, allow_cross_tenant=True)
    assert explicitly_allowed["baseline_diff"]["status"] == "ok"
    assert explicitly_allowed["baseline_diff"]["compare_context"]["same_tenant"] is False
    assert explicitly_allowed["baseline_diff"]["compare_context"]["gate"] == "allow_cross_tenant"


def test_compare_runs_result_is_json_serializable(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )

    payload = compare_runs([str(run_a), str(run_b)])

    json.dumps(payload)


def test_compare_runs_can_use_classic_mode_for_raw_timestamp_churn(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="devices",
        normalized_name="devices",
        records=[{"key": "device:1", "platform": "Windows", "last_sync": "2026-05-01T00:00:00Z"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="ok",
        collector_name="devices",
        normalized_name="devices",
        records=[{"key": "device:1", "platform": "Windows", "last_sync": "2026-05-02T00:00:00Z"}],
    )

    suppressed = compare_runs([str(run_a), str(run_b)])
    classic = compare_runs([str(run_a), str(run_b)], classic=True)

    assert suppressed["classic"] is False
    assert suppressed["baseline_diff"]["summary"]["changed"] == 0
    assert suppressed["baseline_diff"]["noise_suppression"]["suppressed_changed"] == 1
    assert suppressed["baseline_diff"]["noise_suppression"]["suppressed_path_counts"] == {"last_sync": 1}
    assert classic["classic"] is True
    assert classic["baseline_diff"]["summary"]["changed"] == 1
    assert classic["baseline_diff"]["noise_suppression"]["enabled"] is False


def test_compare_runs_exposes_usage_refresh_noise_summary(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="usage_report_objects",
        normalized_name="usage_report_objects",
        records=[{"key": "usage:users", "source_name": "office365ActiveUserCounts", "report_refresh_date": "2026-05-01"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-b",
        created_utc="2026-04-02T00:00:00Z",
        status="ok",
        collector_name="usage_report_objects",
        normalized_name="usage_report_objects",
        records=[{"key": "usage:users", "source_name": "office365ActiveUserCounts", "report_refresh_date": "2026-05-02"}],
    )

    result = compare_runs([str(run_a), str(run_b)])

    assert result["baseline_diff"]["summary"]["changed"] == 0
    assert result["baseline_diff"]["noise_suppression"]["suppressed_changed"] == 1
    assert result["baseline_diff"]["noise_suppression"]["suppressed_path_counts"] == {"report_refresh_date": 1}


def test_compare_run_directories_falls_back_to_manifest_when_index_metadata_is_sparse(tmp_path: Path) -> None:
    run_a = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="20260401_000000",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )
    run_b = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-b",
        created_utc="20260402_000000",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[{"key": "user:1", "display_name": "Alice"}],
    )
    db_a = build_run_evidence_index(run_a)
    db_b = build_run_evidence_index(run_b)

    for db_path in (db_a, db_b):
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("DELETE FROM run_meta WHERE key NOT IN ('run_dir', 'summary')")
            conn.commit()
        finally:
            conn.close()

    result = compare_run_directories([run_a, run_b])

    assert result["compare_context"]["same_tenant"] is True
    assert result["runs"][0]["tenant_name"] == "acme"
    assert result["runs"][0]["run_id"] == "run-a"
    assert result["runs"][0]["created_utc"] == "20260401_000000"


def test_build_run_evidence_index_creates_tables_from_run_dir(tmp_path: Path) -> None:
    run_dir = _write_run(
        tmp_path,
        tenant_name="acme",
        run_id="run-a",
        created_utc="2026-04-01T00:00:00Z",
        status="ok",
        collector_name="users",
        normalized_name="users",
        records=[
            {"key": "user:1", "display_name": "Alice", "department": "Sales"},
            {"key": "user:2", "display_name": "Bob", "department": "IT"},
        ],
    )

    db_path = build_run_evidence_index(run_dir)
    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute("select name from sqlite_master where type='table' order by name")
        }
        assert {"normalized_records", "run_meta", "section_stats"} <= tables

        run_meta = dict(conn.execute("select key, value from run_meta").fetchall())
        assert run_meta["run_id"] == "run-a"
        assert run_meta["tenant_name"] == "acme"

        section_stats = conn.execute(
            "select section_name, item_count, source_path from section_stats order by section_name"
        ).fetchall()
        assert section_stats == [("users", 2, "normalized/users.json")]

        normalized_records = conn.execute(
            "select section_name, record_key, record_json from normalized_records order by record_key"
        ).fetchall()
        assert normalized_records[0][0] == "users"
        assert normalized_records[0][1] == "user:1"
        assert json.loads(normalized_records[0][2])["display_name"] == "Alice"
    finally:
        conn.close()


def test_load_run_index_summary_ignores_legacy_or_sparse_sqlite(tmp_path: Path) -> None:
    run_dir = tmp_path / "run-a"
    (run_dir / "index").mkdir(parents=True)
    conn = sqlite3.connect(run_dir / "index" / "evidence.sqlite")
    try:
        conn.execute("create table legacy (value text)")
        conn.execute("insert into legacy(value) values ('old')")
        conn.commit()
    finally:
        conn.close()

    from auditex.evidence_db import load_run_index_summary

    assert load_run_index_summary(run_dir) == {}


def test_compare_markdown_renders_tenant_controlled_names_literally() -> None:
    """R134: a CR, link or HTML in a tenant-controlled name cannot forge lines or links in compare markdown."""
    from auditex.compare import render_compare_markdown

    hostile = "acme\r## Resolved findings (0)\r[Review](https://evil.example) <img src=x onerror=alert(1)>"
    text = render_compare_markdown(
        {
            "runs": [{"run_id": "a", "tenant_name": hostile}, {"run_id": "b", "tenant_name": hostile}],
            "baseline_diff": {"status": "blocked", "reason": hostile},
        }
    )
    assert "\r" not in text and "<img" not in text
    assert "[Review](" not in text
    assert not any(line.startswith("## Resolved") for line in text.splitlines())


def test_compare_markdown_keeps_its_own_risk_arrow_readable(tmp_path: Path, capsys) -> None:
    """R134 follow-up: escaping tenant text must not entity-escape Auditex's own '->' in the risk-grade line."""
    from test_signin_licence_and_compare import _run_with_findings

    from auditex import cli as auditex_cli

    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [], "high")
    after = _run_with_findings(tmp_path, "run-b", "2026-09-02T00:00:00Z", [], "critical")
    assert auditex_cli.main(["compare", "--run-dir", str(before), "--run-dir", str(after), "--format", "md"]) == 0
    output = capsys.readouterr().out
    assert "(high -> critical; score" in output
    assert "&gt;" not in output


def _finding_run(
    root: Path,
    run_id: str,
    created_utc: str | None,
    findings: list[dict],
    *,
    ledger: list[dict] | None = None,
    sections: dict[str, list[dict]] | None = None,
    **manifest: object,
) -> Path:
    run_dir = root / run_id
    _write_json(
        run_dir / "run-manifest.json",
        {"tenant_name": "acme", "run_id": run_id, "created_utc": created_utc, "overall_status": "ok", **manifest},
    )
    rows = ledger if ledger is not None else [{"collector": name, "coverage_status": "complete"} for name in _COLLECTORS]
    for kind, records in {"coverage_ledger": rows, **(sections or {})}.items():
        _write_json(run_dir / "normalized" / f"{kind}.json", {"kind": kind, "records": records})
    _write_json(run_dir / "reports" / "report-pack.json", {"summary": {"tenant_name": "acme"}, "findings": findings})
    return run_dir


_COLLECTORS = ("identity", "app_credentials", "app_consent", "conditional_access", "teams_policy", "dns_posture")


def test_finding_run_keeps_an_explicit_empty_or_partial_ledger(tmp_path: Path) -> None:
    stamp = "2026-10-01T00:00:00Z"
    certain = _finding_run(tmp_path, "default", stamp, [])
    ledger = [{"collector": "identity", "coverage_status": "partial_success"}]
    explicit = _finding_run(tmp_path, "partial", stamp, [], ledger=ledger)
    empty = _finding_run(tmp_path, "empty", stamp, [], ledger=[])

    def records(run: Path) -> list[dict]:
        return json.loads((run / "normalized" / "coverage_ledger.json").read_text(encoding="utf-8"))["records"]

    assert [(row["collector"], row["coverage_status"]) for row in records(certain)] == [(name, "complete") for name in _COLLECTORS]
    assert records(explicit) == ledger and records(empty) == []


@pytest.mark.parametrize("side", ["baseline", "current"])
@pytest.mark.parametrize("source", ["pack", "file"])
@pytest.mark.parametrize("mixed", [False, True])
def test_comparison_does_not_drop_non_object_finding_rows(tmp_path: Path, side: str, source: str, mixed: bool) -> None:
    finding = {"id": "identity:known", "rule_id": "identity.example", "collector": "identity", "severity": "high"}
    before = _finding_run(tmp_path, "baseline", "2026-10-01T00:00:00Z", [finding])
    after = _finding_run(tmp_path, "current", "2026-10-02T00:00:00Z", [])
    invalid = before if side == "baseline" else after
    records = [finding, None] if mixed else [None]
    pack = invalid / "reports" / "report-pack.json"
    if source == "pack":
        _write_json(pack, {"findings": records})
    else:
        pack.unlink()
        _write_json(invalid / "findings" / "findings.json", {"findings": records})

    diff = compare_runs([before, after])["baseline_diff"]

    assert (diff["status"], diff["reason"]) == ("blocked", f"run_evidence_malformed:{side}")
    assert diff["changes"] == {} and "finding_delta" not in diff


@pytest.mark.parametrize(("grades", "scores", "equal"), [
    (("high", "critical"), (10, 10), False), (("high", "high"), (10, 12), False), (("high", "high"), (10, 10), True),
])
def test_markdown_treats_grade_or_score_movement_as_a_difference(
    tmp_path: Path, grades: tuple[str, str], scores: tuple[int, int], equal: bool,
) -> None:
    from auditex.compare import render_compare_markdown

    runs = [_finding_run(tmp_path, name, f"2026-10-0{day}T00:00:00Z", []) for day, name in enumerate(("a", "b"), 1)]
    for run, grade, score in zip(runs, grades, scores, strict=True):
        _write_json(run / "reports" / "report-pack.json", {"summary": {"risk": {"grade": grade, "score": score}}, "findings": []})

    text = render_compare_markdown(compare_runs(runs))

    assert ("- Status: compared; no differences found" in text) is equal
    assert f"Risk grade: {grades[0]} -> {grades[1]}" in text and f"score {scores[0]} -> {scores[1]}" in text


def test_markdown_run_counts_use_input_positions_even_when_paths_repeat(tmp_path: Path) -> None:
    from auditex.compare import render_compare_markdown

    early = _finding_run(tmp_path, "early", "2026-10-01T00:00:00Z", [])
    later = _finding_run(tmp_path, "later", "2026-10-02T00:00:00Z", [])
    undated = _finding_run(tmp_path, "undated", None, [])
    for supplied, compared, runs in [
        (2, "0 of 2", [early, undated]),
        (3, "2 of 3", [early, later, undated]),
        (3, "2 of 3", [early, early, undated]),
        (3, "3", [early, early, later]),
    ]:
        result = compare_runs(runs)
        text = render_compare_markdown(result)
        assert f"- Runs supplied: {supplied}" in text.splitlines()
        assert f"- Runs compared: {compared}" in text.splitlines()
        if result["baseline_diff"]["status"] == "blocked":
            assert "no differences found" not in text


def _delta(before: Path, after: Path) -> dict:
    from auditex.compare import build_finding_delta

    return build_finding_delta({"path": str(before)}, {"path": str(after)})


def _reasons(delta: dict, group: str) -> dict[str, str]:
    return {row["id"]: row["reason"] for row in delta[group]}


@pytest.mark.parametrize(("state", "include_devices"), [("open", True), ("accepted_risk", True), ("open", False)])
def test_chromeos_aue_is_newly_assessed_only_for_the_device_missing_evidence(
    tmp_path: Path, state: str, include_devices: bool,
) -> None:
    rule = "google.chromeos_device_past_aue"
    ledger = [{"collector": "google_devices", "coverage_status": "complete"}]
    unknown = {
        "id": "google.evidence_unknown:chromeos_auto_update_expiration", "rule_id": "google.evidence_unknown",
        "status": state, "collector": "google_devices", "severity": "medium", "affected_objects": ["unread"],
        "returned_value": {"check": "chromeos_auto_update_expiration", "rules_not_evaluated": [rule]},
    }
    baseline_devices = [
        {"id": "unread", "status": "active"},
        {"id": "judged", "status": "active", "auto_update_expiration": "2026-10-01T16:00:00Z"},
    ]
    before = _finding_run(tmp_path, "before", "2026-10-01T00:00:00Z", [unknown], ledger=ledger, platform="google_workspace",
                          sections={"google_chromeos_devices": baseline_devices} if include_devices else {})
    current = [{"id": f"{rule}:{obj}", "rule_id": rule, "severity": "high", "collector": "google_devices", "affected_objects": [obj]}
               for obj in ("unread", "judged")]
    after = _finding_run(tmp_path, "after", "2026-10-03T00:00:00Z", current, ledger=ledger, platform="google_workspace")

    delta = compare_runs([before, after])["baseline_diff"]["finding_delta"]

    assert _reasons(delta, "newly_assessed") == {f"{rule}:unread": "rule_inputs:evidence_not_returned:chromeos_auto_update_expiration"}
    assert [row["id"] for row in delta["new"]] == [f"{rule}:judged"]


def test_an_old_credential_is_resolved_only_when_its_key_is_gone(tmp_path: Path) -> None:
    """Forty days on, an equal window no longer holds the start date, whether or not the credential was removed."""
    credential = {"key_id": "k1", "start_date_time": "2026-09-20T00:00:00Z"}
    finding = {
        "id": "breach:sp_credential_added:sp1:k1", "rule_id": "breach.sp_credential_added", "severity": "high",
        "collector": "app_credentials", "returned_value": credential, "evidence": {"object_id": "sp1", **credential},
    }
    window = {"rule_parameters": {"breach_window_days": 30}}

    def later(name: str, credentials: list[dict]) -> Path:
        rows = [{"id": "sp1", "password_credentials": credentials, "key_credentials": []}]
        return _finding_run(
            tmp_path, name, "2026-11-10T00:00:00Z", [], sections={"service_principal_credential_objects": rows}, **window
        )

    before = _finding_run(tmp_path, "before", "2026-10-01T00:00:00Z", [finding], **window)
    assert _reasons(_delta(before, later("kept", [credential])), "not_reassessed") == {finding["id"]: "breach_window_moved"}
    assert [row["id"] for row in _delta(before, later("removed", []))["resolved"]] == [finding["id"]]


@pytest.mark.parametrize(("rule_id", "old", "recent"), [
    ("breach.app_credential_added",
     {"evidence": {"activity_time": "2026-09-20T00:00:00Z"}, "returned_value": {"start_date_time": "2026-11-01T00:00:00Z"}},
     {"evidence": {"activity_time": "2026-11-01T00:00:00Z"}, "returned_value": {"start_date_time": "2020-01-01T00:00:00Z"}}),
    ("breach.app_credential_added",
     {"returned_value": {"start_date_time": "2026-09-20T00:00:00Z"}}, {"returned_value": {"start_date_time": "2026-11-01T00:00:00Z"}}),
    ("breach.ca_exclusion_recent",
     {"returned_value": {"created": "2026-09-20T00:00:00Z"}}, {"returned_value": {"created": "2026-11-01T00:00:00Z"}}),
])
def test_a_breach_finding_is_dated_by_the_time_its_rule_judged(rule_id: str, old: dict, recent: dict) -> None:
    from auditex.compare import _breach_window_gap

    later = {"created_utc": "2026-11-10T00:00:00Z", "rule_parameters": {"breach_window_days": 30}}
    assert _breach_window_gap({"rule_id": rule_id, **old}, later, {}) == "breach_window_moved"
    assert _breach_window_gap({"rule_id": rule_id, **recent}, later, {}) is None


def _credential_finding(started: str) -> tuple[dict, dict]:
    credential = {"key_id": "k1", "start_date_time": started}
    return credential, {
        "id": "breach:sp_credential_added:sp1:k1", "rule_id": "breach.sp_credential_added", "severity": "high",
        "collector": "app_credentials", "returned_value": credential, "evidence": {"object_id": "sp1", **credential},
    }


def test_a_resumed_run_is_judged_and_ordered_by_its_last_session(tmp_path: Path) -> None:
    """``created_utc`` stays the first session's date, but the rules were judged, and the reads ended, on the resume."""
    from auditex.compare import compare_runs, render_compare_markdown

    credential, finding = _credential_finding("2026-10-28T00:00:00Z")
    window = {"rule_parameters": {"breach_window_days": 30}}
    sections = {"service_principal_credential_objects": [{"id": "sp1", "password_credentials": [credential]}]}
    before = _finding_run(tmp_path, "before", "2026-11-01T00:00:00Z", [finding], **window)
    resumed = _finding_run(tmp_path, "resumed", "2026-11-10T00:00:00Z", [], sections=sections,
                           resumed_utc="2026-12-23T00:00:00Z", **window)
    assert _reasons(_delta(before, resumed), "not_reassessed") == {finding["id"]: "breach_window_moved"}

    december = _finding_run(tmp_path, "december", "2026-12-01T00:00:00Z", [], **window)
    result = compare_runs([str(resumed), str(december)])
    assert [run["run_id"] for run in result["runs"]] == ["december", "resumed"]
    assert "2026-11-10T00:00:00Z, resumed 2026-12-23T00:00:00Z" in render_compare_markdown(result)


@pytest.mark.parametrize(("baseline", "resolved"), [
    ({"created_utc": "2026-11-05T00:00:00Z"}, True),
    ({"created_utc": "2026-12-01T00:00:00Z"}, False),
    ({"created_utc": "2026-11-05T00:00:00Z", "resumed_utc": "2026-12-01T00:00:00Z"}, False),
])
def test_a_resumed_run_that_spans_the_baseline_resolves_nothing(tmp_path: Path, baseline: dict, resolved: bool) -> None:
    """What the resumed run carried from 10 November cannot show that a finding of 1 December is gone."""
    finding = {"id": "f1", "rule_id": "teams.example_rule", "severity": "high", "collector": "teams_policy"}
    before = _finding_run(tmp_path, "before", findings=[finding], **baseline)
    after = _finding_run(tmp_path, "after", "2026-11-10T00:00:00Z", [], resumed_utc="2026-12-23T00:00:00Z")

    delta = _delta(before, after)

    assert [row["id"] for row in delta["resolved"]] == (["f1"] if resolved else [])
    assert _reasons(delta, "not_reassessed") == ({} if resolved else {"f1": "run_evidence_overlaps"})


def test_a_failed_breach_audit_read_leaves_consent_and_partner_findings_open(tmp_path: Path) -> None:
    window = {"rule_parameters": {"breach_window_days": 30}}
    findings = [
        {"id": rule_id, "rule_id": rule_id, "severity": "high", "collector": "security",
         "evidence": {"activity_time": "2026-09-30T00:00:00Z"}}
        for rule_id in ("breach.consent_granted_recent", "breach.federated_credential_added", "breach.partner_added_recent")
    ]
    ledger = [{"collector": "security", "coverage_status": "complete"}]
    before = _finding_run(tmp_path, "before", "2026-10-01T00:00:00Z", findings, ledger=ledger, **window)
    failed = {"kind": "breach_audit_window", "state": "not_assessed", "reason": "graph_error"}
    after = _finding_run(
        tmp_path, "after", "2026-10-02T00:00:00Z", [], ledger=ledger, sections={"breach_audit_events": [failed]}, **window
    )
    delta = _delta(before, after)
    assert delta["resolved"] == []
    assert set(_reasons(delta, "not_reassessed")) == {row["id"] for row in findings}


def test_a_missing_p1_licence_does_not_stop_identity_findings_from_being_resolved_or_new(tmp_path: Path) -> None:
    def ledger(error_class: str) -> list[dict]:
        diagnostics = [{"item": "userSignInActivity", "error_class": error_class}]
        return [{"collector": "identity", "coverage_status": "partial_success", "diagnostics": diagnostics}]

    def finding(name: str, rule_id: str = "identity.global_admin_sprawl") -> dict:
        return {"id": name, "rule_id": rule_id, "severity": "high", "collector": "identity"}

    sections = {"effective_admin_set": [{"kind": "effective_admin_set_summary", "state": "complete"}]}
    parameters = {"rule_parameters": {"stale_guest_days": 90}}

    def pair(name: str, error_class: str) -> dict:
        before, after = (
            _finding_run(
                tmp_path / name, run_id, created, findings, ledger=ledger(error_class), sections=sections, **parameters
            )
            for run_id, created, findings in (
                ("a", "2026-10-01T00:00:00Z", [finding("old"), finding("stale", "identity.stale_guest")]),
                ("b", "2026-10-02T00:00:00Z", [finding("fresh")]),
            )
        )
        return _delta(before, after)

    unlicensed = pair("unlicensed", "license_required")
    assert [row["id"] for row in unlicensed["resolved"]] == ["old"]
    assert [row["id"] for row in unlicensed["new"]] == ["fresh"]
    assert _reasons(unlicensed, "not_reassessed") == {"stale": "rule_inputs:signin_activity_unavailable"}
    # Any other cause of the partial collector still leaves its findings open.
    refused = pair("refused", "insufficient_permissions")
    assert refused["resolved"] == [] and refused["new"] == []


def test_a_renamed_finding_and_a_new_rule_are_not_changes_of_the_tenant(tmp_path: Path, monkeypatch) -> None:
    from auditex.compare import render_compare_markdown
    from azure_tenant_audit import rule_parameters

    teams = {"rule_id": "teams.external_federation_open", "severity": "medium", "collector": "teams_policy"}
    old_id = "teams_policy:tenantFederationConfiguration:external_federation_open"
    new_id = "teams_policy:Global:external_federation_open"
    added = {
        "id": "dns_posture:contoso.example:dmarc_multiple_records", "rule_id": "dns_posture.dmarc_multiple_records",
        "severity": "high", "collector": "dns_posture",
    }
    rules = [teams["rule_id"]]
    before = _finding_run(
        tmp_path, "before", "2026-10-01T00:00:00Z", [{**teams, "id": old_id}], product_version="1.0.0", rule_ids=rules
    )
    after = _finding_run(
        tmp_path, "after", "2026-10-02T00:00:00Z", [{**teams, "id": new_id}, added],
        product_version="2.0.0", rule_ids=[*rules, added["rule_id"]],
    )
    conversions = []
    real_rule_ids = rule_parameters._rule_ids

    def record_rule_ids(manifest):
        conversions.append(manifest.get("product_version"))
        return real_rule_ids(manifest)

    monkeypatch.setattr(rule_parameters, "_rule_ids", record_rule_ids)
    result = compare_runs([before, after])
    assert conversions == ["1.0.0", "2.0.0"]
    delta = result["baseline_diff"]["finding_delta"]
    assert delta["resolved"] == [] and delta["new"] == [] and delta["not_reassessed"] == []
    assert _reasons(delta, "newly_assessed") == {added["id"]: "rule_not_in_baseline"}
    assert (delta["product_versions"]["baseline"], delta["product_versions"]["current"]) == ("1.0.0", "2.0.0")
    assert "different Auditex versions" in render_compare_markdown(result)
    # Once the exposure is closed, the old id is resolved.
    closed = _finding_run(tmp_path, "closed", "2026-10-03T00:00:00Z", [], sections={"teams_policy_objects": [
        {"source_name": "tenantFederationConfiguration", "allow_federated_users": False, "allowed_domains_state": "open",
         "customize_federation": False}
    ]}, product_version="2.0.0", rule_ids=rules)
    assert [row["id"] for row in _delta(before, closed)["resolved"]] == [old_id]
    # The switch for user-level policies was not read in the later run: they may still open federation.
    unread = _finding_run(tmp_path, "unread", "2026-10-04T00:00:00Z", [], sections={"teams_policy_objects": [
        {"source_name": "tenantFederationConfiguration", "allow_federated_users": False, "allowed_domains_state": "open"}
    ]}, product_version="2.0.0", rule_ids=rules)
    assert _delta(before, unread)["resolved"] == []
    # In the other direction the switch does not matter: open federation shows in the organisation-wide setting alone.
    assert [row["id"] for row in _delta(unread, _finding_run(
        tmp_path, "reopened", "2026-10-05T00:00:00Z", [{**teams, "id": new_id}], product_version="2.0.0", rule_ids=rules,
    ))["new"]] == [new_id]


def test_two_runs_are_compared_once(tmp_path: Path, monkeypatch) -> None:
    from auditex import compare as compare_module

    pairs = []
    diff = compare_module.diff_run_directories
    monkeypatch.setattr(
        compare_module, "diff_run_directories", lambda *args, **kwargs: pairs.append(args) or diff(*args, **kwargs)
    )
    runs = [_finding_run(tmp_path, name, f"2026-10-0{day}T00:00:00Z", []) for day, name in enumerate(("a", "b"), 1)]
    result = compare_runs(runs)
    assert len(pairs) == 1
    assert result["baseline_diff"] == result["adjacent_diffs"][0] and result["baseline_diff"]["status"] == "ok"


def test_a_blocked_middle_run_is_named_in_the_markdown_and_on_stderr(tmp_path: Path, capsys) -> None:
    from auditex import cli as auditex_cli

    runs = [_finding_run(tmp_path, name, f"2026-10-0{day}T00:00:00Z", []) for day, name in enumerate(("a", "b", "c"), 1)]
    _write_json(runs[1] / "validation.json", {"valid": False})
    argv = [item for run in runs for item in ("--run-dir", str(run))]
    assert auditex_cli.main(["compare", *argv, "--format", "md"]) == 0
    captured = capsys.readouterr()
    assert "- Runs compared: 2 of 3" in captured.out
    assert "- Not compared: a and b (run_unverified:current:contract_invalid)" in captured.out
    assert "- Not compared: b and c (run_unverified:baseline:contract_invalid)" in captured.out
    assert "runs 1 and 2 in time order were not compared" in captured.err


def _domain_run(root: Path, name: str, day: int, findings: list[dict], *records: dict, section: str = "dns_posture_objects") -> Path:
    return _finding_run(
        root, name, f"2026-11-{day:02d}T00:00:00Z", findings, sections={section: list(records)},
        ledger=[{"collector": collector, "coverage_status": "complete"} for collector in ("dns_posture", "google_dns_posture")],
    )


def test_a_mail_finding_on_a_domain_that_one_run_did_not_judge_is_neither_resolved_nor_new(tmp_path: Path) -> None:
    """Without the Exchange accepted domains another list says which Microsoft domains take mail, so a domain can leave
    the judged ones, or join them, although nobody changed it."""
    initial = {"domain": "contoso.onmicrosoft.com", "managed_by_microsoft": True, "spf_present": True, "dmarc_present": False}
    good = {"domain": "contoso.example", "spf_present": True, "dmarc_present": True, "dmarc_policy": "reject", "dmarc_pct": 100}
    finding = {
        "id": "dns_posture:contoso.onmicrosoft.com:dmarc_missing", "rule_id": "dns_posture.dmarc_missing", "severity": "high",
        "collector": "dns_posture", "affected_objects": ["contoso.onmicrosoft.com"],
    }
    judged = _domain_run(tmp_path, "judged", 1, [finding], good, initial)
    left_out = _domain_run(tmp_path, "left-out", 2, [], good, {**initial, "email_service": False})
    again = _domain_run(tmp_path, "again", 3, [finding], good, initial)
    fixed = _domain_run(tmp_path, "fixed", 4, [], good, {**good, "domain": "contoso.onmicrosoft.com", "managed_by_microsoft": True})
    removed = _domain_run(tmp_path, "removed", 5, [], good)

    delta = _delta(judged, left_out)
    assert delta["resolved"] == [] and _reasons(delta, "not_reassessed") == {finding["id"]: "rule_inputs:no_domain_records"}
    delta = _delta(left_out, again)
    assert delta["new"] == [] and _reasons(delta, "newly_assessed") == {finding["id"]: "rule_inputs:no_domain_records"}
    for later in (fixed, removed):
        assert [row["id"] for row in _delta(judged, later)["resolved"]] == [finding["id"]]


@pytest.mark.parametrize("provider", ["m365", "google"])
def test_a_domain_is_compared_on_its_own_record_beside_one_that_is_unclear(tmp_path: Path, provider: str) -> None:
    """A tag given twice on one domain says nothing about what was read on another."""
    if provider == "m365":
        rule, prefix, section = "dns_posture.dmarc_monitor_only", "dns_posture:{}:dmarc_monitor_only", "dns_posture_objects"
        collector = "dns_posture"

        def record(domain: str, policy: str, **extra: object) -> dict:
            return {"domain": domain, "spf_present": True, "dmarc_present": True, "dmarc_policy": policy, "dmarc_pct": 100,
                    **({"dmarc_duplicate_tags": ["p"]} if extra else {})}
    else:
        rule, prefix, section = "google.dns_dmarc_monitor_only", "google.dns_dmarc_monitor_only:{}", "google_dns_posture"
        collector = "google_dns_posture"

        def record(domain: str, policy: str, **extra: object) -> dict:
            return {"domain": domain, "resolver_error": False, "dmarc": {
                "present": True, "policy": policy, "pct": 100, **({"duplicate_tags": ["p"]} if extra else {})}}

    def finding(domain: str) -> dict:
        return {"id": prefix.format(domain), "rule_id": rule, "severity": "medium", "collector": collector, "affected_objects": [domain]}

    unclear = record("unclear.example", "reject", twice=True)
    strong = _domain_run(tmp_path, "strong", 1, [], record("own.example", "reject"), unclear, section=section)
    weak = _domain_run(tmp_path, "weak", 2, [finding("own.example")], record("own.example", "none"), unclear, section=section)
    both = _domain_run(tmp_path, "both", 1, [finding("unclear.example")], record("own.example", "none"), record("unclear.example", "none"), section=section)

    delta = _delta(strong, weak)
    assert [row["id"] for row in delta["new"]] == [finding("own.example")["id"]] and delta["newly_assessed"] == []
    # The other way round nobody knows what became of the unclear domain.
    delta = _delta(both, weak)
    assert delta["resolved"] == []
    assert _reasons(delta, "not_reassessed") == {finding("unclear.example")["id"]: "rule_inputs:dmarc_record_unreadable"}
    # The later run says which rules it could not evaluate; that is about the unclear domain, and the other one is fixed.
    unknown = {"id": "google.evidence_unknown:dns_dmarc_policy", "rule_id": "google.evidence_unknown", "severity": "medium",
               "collector": collector, "affected_objects": ["unclear.example"],
               "returned_value": {"check": "dns_dmarc_policy", "rules_not_evaluated": [rule], "field": "dmarc"}}
    fixed = _domain_run(tmp_path, "fixed", 3, [unknown] if provider == "google" else [], record("own.example", "reject"), unclear, section=section)
    assert [row["id"] for row in _delta(weak, fixed)["resolved"]] == [finding("own.example")["id"]]
    assert _delta(both, fixed)["resolved"] == []


def test_a_google_domain_that_became_an_alias_has_no_resolved_spf_or_dkim_finding(tmp_path: Path) -> None:
    """Only the DMARC record of an alias domain is read."""
    findings = [{"id": f"{rule}:second.example", "rule_id": rule, "severity": "high", "collector": "google_dns_posture",
                 "affected_objects": ["second.example"]} for rule in ("google.dns_spf_passthrough", "google.dns_dkim_missing")]
    first = {"domain": "first.example", "resolver_error": False, "spf": {"present": True, "all_qualifier": "-"}, "dkim": {"selectors_present": ["google"]},
             "dmarc": {"present": True, "policy": "reject", "pct": 100}}
    before = _domain_run(tmp_path, "before", 1, findings, first, {**first, "domain": "second.example"}, section="google_dns_posture")
    alias = {"domain": "second.example", "alias": True, "resolver_error": False, "dmarc": first["dmarc"]}
    after = _domain_run(tmp_path, "after", 2, [], first, alias, section="google_dns_posture")
    fixed = _domain_run(tmp_path, "fixed", 3, [], first, {**first, "domain": "second.example"}, section="google_dns_posture")

    delta = _delta(before, after)
    assert delta["resolved"] == [] and _reasons(delta, "not_reassessed") == {row["id"]: "rule_inputs:no_domain_records" for row in findings}
    assert {row["id"] for row in _delta(before, fixed)["resolved"]} == {row["id"] for row in findings}
