"""Breach sweep B4: domain federation and domain-added rules from breach_audit_events."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from azure_tenant_audit import breach
from azure_tenant_audit.breach import domains
from azure_tenant_audit.breach.report import build_breach_sweep
from azure_tenant_audit.normalize import build_normalized_snapshot

NOW = datetime(2026, 11, 29, tzinfo=UTC)
FED, ADDED = domains.FEDERATION_CHANGED, domains.ADDED_RECENT


def _event(eid: str, activity: str, time: str = "2026-11-20T10:00:00Z", result: str = "success") -> dict:
    return {"id": eid, "activityDateTime": time, "activityDisplayName": activity, "result": result,
            "category": "DirectoryManagement", "initiatedBy": {"user": {"id": "u1"}},
            "targetResources": [{"id": "contoso.example"}]}


def _acts(**by_name: str) -> list[dict]:
    """Stream outcomes in the collector's shape; ``cut`` is a stream read ok but stopped at its row cap."""
    return [{"activity": n, "status": "ok" if s == "cut" else s, "item_count": 0, "collection_truncated": s == "cut"}
            for n, s in by_name.items()]


ALL_OK = _acts(**{name: "ok" for names in domains.ACTIVITIES.values() for name in sorted(names)})


def _snapshot(*events: dict, start: str = "2026-10-30T00:00:00Z", end: str = "2026-11-29T00:00:00Z", **section) -> dict:
    raw = {"value": list(events), "window_start": start, "window_end": end, "activities": ALL_OK, "retention_days": 30,
           **section}
    return build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"security": {"breachAudits": raw}})


def _ids(snapshot: dict) -> set[str]:
    return {f["rule_id"] for f in breach.run_rules(snapshot, now=NOW) if breach.is_breach_rule(f["rule_id"])}


def test_federation_change_raises_high_and_added_domain_raises_medium() -> None:
    snapshot = _snapshot(_event("e1", "Set federation settings on domain"), _event("e2", "Verify domain"))
    found = {f["rule_id"]: f for f in breach.run_rules(snapshot, now=NOW)}
    assert found[FED]["severity"] == "high" and found[FED]["affected_objects"] == ["contoso.example"]
    assert found[ADDED]["severity"] == "medium" and found[ADDED]["id"] == "breach:domain:e2:added"
    assert _ids(_snapshot(_event("e3", "Set domain authentication"), _event("e4", "Add verified domain"))) == {FED, ADDED}


def test_old_failed_or_unrelated_events_raise_nothing() -> None:
    old = _event("e1", "Set federation settings on domain", time="2026-09-01T00:00:00Z")
    failed = _event("e2", "Verify domain", result="failure")
    other = _event("e3", "Update user")
    assert _ids(_snapshot(old, failed, other)) == set()
    assert _ids(_snapshot()) == set() and domains.gaps(_snapshot()) == {}


def test_window_days_decides_what_is_recent() -> None:
    snapshot = _snapshot(_event("e1", "Add unverified domain", time="2026-11-10T00:00:00Z"))
    assert ADDED in {f["rule_id"] for f in breach.run_rules(snapshot, now=NOW, window=30)}
    assert ADDED not in {f["rule_id"] for f in breach.run_rules(snapshot, now=NOW, window=7)}


def test_missing_or_not_assessed_window_gives_no_finding_and_a_reason() -> None:
    event = _event("e1", "Set federation settings on domain")
    assert domains.gaps({}) == {FED: "section_absent", ADDED: "section_absent"}
    blocked = _snapshot(event, not_assessed_reason="no_valid_activities")
    assert _ids(blocked) == set()
    assert domains.gaps(blocked) == {FED: "no_valid_activities", ADDED: "no_valid_activities"}
    assert domains.partials(blocked, window_days=30) == {}


def test_short_audit_span_is_partial_with_the_span_days() -> None:
    snapshot = _snapshot(_event("e1", "Verify domain", time="2026-11-25T00:00:00Z"), start="2026-11-22T00:00:00Z")
    assert ADDED in _ids(snapshot) and domains.gaps(snapshot) == {}
    assert domains.partials(snapshot, window_days=30) == {FED: "audit_span_short:7", ADDED: "audit_span_short:7"}
    assert domains.partials(_snapshot(), window_days=30) == {}
    assert domains.partials(snapshot, window_days=7) == {}
    assert domains.partials(_snapshot(), window_days=30) == {}


def test_failed_or_cut_activity_reads_are_partial_or_not_assessed() -> None:
    def acts(**changed: str) -> list[dict]:
        merged = {item["activity"]: item["status"] for item in ALL_OK} | changed
        return _acts(**merged)

    some = _snapshot(activities=acts(**{"Verify domain": "failed"}))
    assert domains.gaps(some) == {} and domains.partials(some, window_days=30) == {ADDED: "activity_read_failed"}
    every = _snapshot(_event("e1", "Set federation settings on domain"),
                      activities=acts(**{"Set federation settings on domain": "failed", "Set domain authentication": "failed"}))
    assert domains.gaps(every) == {FED: "activity_read_failed"} and FED not in _ids(every)
    cut = _snapshot(activities=acts(**{"Set domain authentication": "cut"}))
    assert domains.partials(cut, window_days=30) == {FED: "collection_truncated"}


@pytest.mark.parametrize("activity", ["Update application", "Update service principal"])
@pytest.mark.parametrize("outcome", ["cut", "failed"])
@pytest.mark.parametrize("events", [(), (_event("e1", "Verify domain", time="2026-09-01T00:00:00Z"),)], ids=["empty", "old-event"])
def test_domain_coverage_stays_complete_when_federated_credential_stream_is_incomplete(
    activity: str, outcome: str, events: tuple[dict, ...],
) -> None:
    section_gap = {"collection_truncated": True} if outcome == "cut" else {"error_class": "incomplete_evidence"}
    snapshot = _snapshot(*events, activities=[*ALL_OK, *_acts(**{activity: outcome})], **section_gap)
    assert domains.gaps(snapshot) == {}
    assert domains.partials(snapshot, window_days=30, now=NOW) == {}
    block = build_breach_sweep(
        provider="m365", findings=[], normalized_snapshot=snapshot, window_days=30, now=NOW,
        coverage_ledger=[
            {"collector": "domains_hybrid", "coverage_status": "complete_exact_scope"},
            {"collector": "security", "coverage_status": "partial_success"},
        ],
    )
    row = next(row for row in block["signals"] if row["id"] == "m365.domain_federation")
    assert (row["status"], row["reason"], row["limits"]) == ("clear", None, ["audit_retention_7_days_free_30_days_p1"])


def test_absent_or_misspelled_streams_never_read_clear() -> None:
    event = _event("e1", "Set federation settings on domain")
    # No streams at all (an empty or fully misspelled list): not assessed, whatever the rows say.
    empty = _snapshot(event, activities=[])
    assert domains.gaps(empty) == {FED: "activity_streams_absent", ADDED: "activity_streams_absent"}
    assert _ids(empty) == set()
    # One valid stream and one typo: the rule is assessed but partial, never complete.
    mixed = _snapshot(activities=_acts(**{"Verify domain": "ok", "Verfiy domain": "failed"}))
    assert domains.gaps(mixed) == {FED: "activity_streams_absent"}
    assert domains.partials(mixed, window_days=30) == {ADDED: "activity_stream_missing"}


def test_window_longer_than_retention_is_partial_and_unknown_retention_reads_seven() -> None:
    free = _snapshot(retention_days=7)
    assert domains.partials(free, window_days=30) == {FED: "retention_limited:7", ADDED: "retention_limited:7"}
    assert domains.partials(free, window_days=7) == {}
    raw = {"value": [], "window_start": "2026-10-30T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", "activities": ALL_OK}
    unknown = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"security": {"breachAudits": raw}})
    assert domains.partials(unknown, window_days=30)[FED] == "retention_limited:7"
    covered = _snapshot(covered_start="2026-11-22T00:00:00Z", retention_days=30)
    assert domains.partials(covered, window_days=30)[ADDED] == "audit_span_short:7"


def test_offline_replay_raises_the_finding_in_the_bundle(tmp_path) -> None:  # noqa: ANN001
    import json

    from azure_tenant_audit import cli

    section = {"value": [_event("e1", "Set federation settings on domain", time="2026-11-20T10:00:00Z")],
               "window_start": "2026-10-30T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", "activities": ALL_OK,
               "retention_days": 30}
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"security": {"breachAudits": section, "signIns": {"value": []}}}), encoding="utf-8")
    argv = ["--tenant-name", "ci", "--offline", "--sample", str(sample), "--as-of", "2026-11-29", "--run-name", "b4",
            "--out", str(tmp_path)]
    assert cli.main(argv) == 0
    payload = json.loads((tmp_path / "ci-b4" / "findings" / "findings.json").read_text(encoding="utf-8"))
    rows = payload["findings"] if isinstance(payload, dict) else payload
    assert [r["id"] for r in rows if r["rule_id"] == FED] == ["breach:domain:e1:federation"]


def test_replay_coverage_is_an_interval_that_must_contain_the_rule_interval() -> None:
    # A 30-day read that ended a month before the as-of instant: the right length, the wrong interval.
    disjoint = _snapshot(start="2026-09-01T00:00:00Z", end="2026-10-01T00:00:00Z")
    assert domains.partials(disjoint, window_days=30, now=NOW) == {FED: "audit_span_short:0", ADDED: "audit_span_short:0"}
    # A read that ended ten days before the as-of instant covers 20 of the 30 days asked for.
    stale = _snapshot(start="2026-10-20T00:00:00Z", end="2026-11-19T00:00:00Z")
    assert domains.partials(stale, window_days=30, now=NOW)[FED] == "audit_span_short:20"
    # Seven days of recorded coverage in a 30-day window is short whatever the record claims about retention.
    seven = _snapshot(covered_start="2026-11-22T00:00:00Z", retention_days=30)
    assert domains.partials(seven, window_days=30, now=NOW)[ADDED] == "audit_span_short:7"
    # A record that claims a long window but whose retention is 7 days is bounded by the retention, not the claim.
    claimed = _snapshot(retention_days=7)
    assert domains.partials(claimed, window_days=7, now=NOW) == {}
    assert domains.partials(_snapshot(), window_days=30, now=NOW) == {}
    # The report block judges the same interval at the run's as-of instant.
    block = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=disjoint, coverage_ledger=None,
                               window_days=30, now=NOW)
    row = next(r for r in block["signals"] if r["id"] == "m365.domain_federation")
    assert row["status"] in ("partial", "not_assessed") and "breach.domain_federation_changed:audit_span_short:0" in row["limits"]


def test_partial_streams_and_malformed_rows_make_the_rule_partial_and_are_counted() -> None:
    merged = {item["activity"]: item["status"] for item in ALL_OK}
    partial = _snapshot(activities=_acts(**(merged | {"Verify domain": "partial"})))
    assert domains.partials(partial, window_days=30, now=NOW) == {ADDED: "activity_read_partial"}
    # A status the collector never writes is not its shape: the whole read is not assessed, never partial or clear.
    unknown_status = _snapshot(activities=_acts(**(merged | {"Verify domain": "weird"})))
    assert domains.gaps(unknown_status) == {FED: "malformed_section", ADDED: "malformed_section"}

    no_time = {**_event("m1", "Verify domain"), "activityDateTime": None}
    no_target = {**_event("m2", "Verify domain"), "targetResources": [{"displayName": "x"}]}
    snapshot = _snapshot(no_time, no_target, _event("ok1", "Set federation settings on domain"))
    window = next(r for r in snapshot["breach_audit_events"]["records"] if r["kind"] == "breach_audit_window")
    assert window["malformed_rows"] == 2 and window["malformed_activities"] == ["Verify domain"]
    assert domains.partials(snapshot, window_days=30, now=NOW) == {ADDED: "malformed_rows:2"}
    assert _ids(snapshot) == {FED}  # the malformed rows are never used as events
    no_activity = {**_event("m3", "Verify domain"), "activityDisplayName": None}
    assert domains.partials(_snapshot(no_activity), window_days=30, now=NOW) == {
        FED: "malformed_rows:1", ADDED: "malformed_rows:1"}
    # A section-level error with no stream to blame is still not a clean read.
    flagged = _snapshot(_event("ok2", "Add verified domain", time="2026-09-01T00:00:00Z"), error_class="incomplete_evidence")
    assert domains.partials(flagged, window_days=30, now=NOW) == {FED: "audit_read_partial", ADDED: "audit_read_partial"}


def test_a_failed_or_partial_breach_read_leaves_prior_domain_findings_unassessed_in_compare(tmp_path) -> None:
    """The security collector stays ok when only ``breachAudits`` fails, so the finding must not read resolved."""
    from support import RunBundleBuilder, write_json

    from auditex.compare import build_finding_delta

    def run(name: str, snapshot: dict, findings: list[dict]) -> Path:
        path = (
            RunBundleBuilder(tmp_path, name=name)
            .manifest(run_id=name, rule_parameters={"breach_window_days": 30}, created_utc="2026-11-28T00:00:00Z" if name == "first" else "2026-11-29T00:00:00Z")
            .summary(collectors=[{"name": "security", "status": "ok", "item_count": 1}])
            .report_pack(summary={"tenant_name": "acme", "finding_count": len(findings)}, findings=findings)
            .build()
        )
        write_json(path / "normalized" / "breach_audit_events.json", snapshot["breach_audit_events"])
        return path

    fed = {"id": "breach:domain:e1:federation", "rule_id": FED, "severity": "high", "status": "open",
           "title": "federation", "collector": "security", "evidence": {"activity_time": "2026-11-20T10:00:00Z"}}
    first = run("first", _snapshot(_event("e1", "Set federation settings on domain")), [fed])
    failed = run("later", _snapshot(error_class="graph_error", value=[]), [])
    delta = build_finding_delta({"path": str(first)}, {"path": str(failed)})
    assert delta["resolved"] == []
    assert [row["reason"] for row in delta["not_reassessed"]] == ["rule_inputs:breach_audit_not_assessed"]
    partial = run("later2", _snapshot(collection_truncated=True), [])
    assert [row["reason"] for row in build_finding_delta({"path": str(first)}, {"path": str(partial)})["not_reassessed"]] == [
        "rule_inputs:breach_audit_partial"]
    # A whole read that no longer shows the event still resolves it.
    whole = run("later3", _snapshot(), [])
    d = build_finding_delta({"path": str(first)}, {"path": str(whole)})
    assert [row["id"] for row in d["resolved"]] == [fed["id"]]


def test_an_event_that_only_aged_out_of_the_later_window_is_not_resolved(tmp_path) -> None:
    from support import RunBundleBuilder, write_json

    from auditex.compare import build_finding_delta

    def run(name: str, created: str, snapshot: dict, findings: list[dict]) -> Path:
        path = (
            RunBundleBuilder(tmp_path, name=name)
            .manifest(run_id=name, rule_parameters={"breach_window_days": 30}, created_utc=created)
            .summary(collectors=[{"name": "security", "status": "ok", "item_count": 1}])
            .report_pack(summary={"tenant_name": "acme", "finding_count": len(findings)}, findings=findings)
            .build()
        )
        write_json(path / "normalized" / "breach_audit_events.json", snapshot["breach_audit_events"])
        return path

    snapshot = _snapshot(_event("e1", "Set federation settings on domain"))
    raised = [row for row in breach.run_rules(snapshot, now=NOW) if row["rule_id"] == FED]
    first = run("first", "2026-11-29T00:00:00Z", snapshot, raised)
    # 40 days later the window is as long and the read is whole, but the event of 20 November is out of its reach.
    later = run("later", "2027-01-08T00:00:00Z", _snapshot(start="2026-12-09T00:00:00Z", end="2027-01-08T00:00:00Z"), [])
    delta = build_finding_delta({"path": str(first)}, {"path": str(later)})
    assert delta["resolved"] == []
    assert [row["reason"] for row in delta["not_reassessed"]] == ["breach_window_moved"]
