"""Breach-sweep audit read (B1): one filtered directoryAudits GET per pinned activity name."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from azure_tenant_audit import breach, cli
from azure_tenant_audit.collectors import security
from azure_tenant_audit.collectors.security import SecurityCollector
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.output import AuditWriter

DOMAIN_EVENT = {
    "id": "Directory_evt-1",
    "activityDateTime": "2026-11-20T10:00:00Z",
    "activityDisplayName": "Set federation settings on domain",
    "category": "DirectoryManagement",
    "result": "success",
    "initiatedBy": {"user": {"id": "user-1", "userPrincipalName": "someone@example.test"}},
    "targetResources": [
        {
            "id": "domain-1",
            "displayName": "contoso.example",
            "modifiedProperties": [
                {"displayName": "IssuerUri", "oldValue": "[]", "newValue": '"https://sts.evil.example/adfs"'},
                {"displayName": "SigningCertificate", "oldValue": None, "newValue": "MIIB-secret-looking-blob"},
            ],
        }
    ],
}


class _AuditClient:
    def __init__(self, fail: set[str] | None = None, rows_per_call: int = 1) -> None:
        self.filters: list[str] = []
        self.fail = fail or set()
        self.rows_per_call = rows_per_call

    def get_all(self, path, params=None):  # noqa: ANN001
        if path == "/subscribedSkus":
            raise GraphError("Forbidden", status=403)
        flt = (params or {}).get("$filter", "")
        if path != "/auditLogs/directoryAudits" or "activityDisplayName" not in flt:
            return []
        self.filters.append(flt)
        if any(f"'{name}'" in flt for name in self.fail):
            raise GraphError("Forbidden", status=403)
        if "Set federation settings on domain" in flt:
            return [DOMAIN_EVENT]
        return [{"id": f"x-{len(self.filters)}-{i}"} for i in range(self.rows_per_call)]


def _window(records):  # noqa: ANN001, ANN202
    return next(r for r in records if r["kind"] == "breach_audit_window")


def _run(client, **context):  # noqa: ANN001, ANN003
    return SecurityCollector().run({"client": client, "audit_logger": None, **context})


@pytest.mark.parametrize("plan", ["AAD_PREMIUM", "AAD_PREMIUM_P2"])
def test_breach_sweep_reads_premium_retention_without_licensing_collector(plan: str) -> None:
    from azure_tenant_audit.presets import load_collector_presets

    class PremiumClient(_AuditClient):
        def get_all(self, path, params=None):  # noqa: ANN001
            if path == "/subscribedSkus":
                return [{"servicePlans": [{"servicePlanName": plan}]}]
            return super().get_all(path, params)

    assert "security" in load_collector_presets()["breach-sweep"]["include"]
    result = _run(PremiumClient(), **cli._collector_extra("security", {}, None, None))
    section = result.payload["breachAudits"]
    assert (section["retention_days"], section["retention_basis"], section["retention_limited"]) == (30, "licence", False)
    assert next(row for row in result.coverage if row["name"] == "breachAudits")["status"] == "ok"
    records = build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"security": result.payload}
    )["breach_audit_events"]["records"]
    assert _window(records)["state"] == "read"


def test_pinned_activity_strings_and_one_filtered_get_each() -> None:
    # Reference: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
    pinned = {
        "Add unverified domain",
        "Add verified domain",
        "Verify domain",
        "Set domain authentication",
        "Set federation settings on domain",
        "Add partner to company",
        "Add a partner to cross-tenant access setting",
        "Update conditional access policy",
        "Consent to application",
        "Update application",
        "Update service principal",
        "Update application - Certificates and secrets management",
        "Update application \u2013 Certificates and secrets management ",
        "Add service principal credentials",
    }
    assert pinned <= set(security.BREACH_AUDIT_ACTIVITIES)
    client = _AuditClient()
    result = _run(client, since="2026-11-01T00:00:00Z", until="2026-11-29T00:00:00Z")

    assert len(client.filters) == 14
    for name, flt in zip(security.BREACH_AUDIT_ACTIVITIES, client.filters, strict=True):
        assert f"activityDisplayName eq '{name}'" in flt
        assert "activityDateTime ge 2026-11-01T00:00:00Z" in flt and "activityDateTime le 2026-11-29T00:00:00Z" in flt
    section = result.payload["breachAudits"]
    assert (section["window_start"], section["window_end"]) == ("2026-11-01T00:00:00Z", "2026-11-29T00:00:00Z")
    assert section["collection_truncated"] is False
    assert [row["name"] for row in result.coverage if row["name"] == "breachAudits"] == ["breachAudits"]


@pytest.mark.parametrize("parseable", [True, False])
def test_ca_audit_values_are_projected_before_live_or_offline_storage(tmp_path: Path, parseable: bool) -> None:
    activity = "Update conditional access policy"
    policy_id = "00000000-0000-0000-0000-0000000000a1"
    old_id = "00000000-0000-0000-0000-0000000000b1"
    group_id = "00000000-0000-0000-0000-0000000000b2"
    role_id = "00000000-0000-0000-0000-0000000000b3"
    policy = {
        "id": policy_id, "displayName": "Private policy title" * 30,
        "conditions": {"users": {"excludeUsers": [old_id], "excludeGroups": [], "excludeRoles": []}},
        "grantControls": {"termsOfUse": ["private grant configuration"]},
    }
    old = json.dumps(policy)
    policy["conditions"]["users"].update(excludeGroups=[group_id], excludeRoles=[role_id])
    event = {
        "id": "Directory_CA_event", "activityDateTime": "2026-11-20T10:00:00Z",
        "activityDisplayName": "Update Conditional Access policy", "category": "Policy", "result": "success",
        "initiatedBy": {"user": {"id": "actor-id", "displayName": "Private actor name"}},
        "targetResources": [{
            "id": policy_id, "displayName": "Private target name",
            "modifiedProperties": [
                {"displayName": "ConditionalAccessPolicy", "oldValue": old if parseable else "private malformed text",
                 "newValue": json.dumps(policy)},
                {"displayName": "Unrelated property", "newValue": "private other value"},
            ],
        }],
    }

    class Client(_AuditClient):
        def get_all(self, path, params=None):  # noqa: ANN001
            query = (params or {}).get("$filter", "")
            if path == "/auditLogs/directoryAudits" and ("activityDisplayName" not in query or f"activityDisplayName eq '{activity}'" in query):
                return [event]
            return []

    collected = _run(Client(), since="2026-10-30T00:00:00Z", until="2026-11-29T00:00:00Z", entra_retention_days=30)
    section = collected.payload["breachAudits"]
    kept, = section["value"]
    expected = ({"state": "read", "old_excluded_ids": [old_id], "new_excluded_ids": [old_id, group_id, role_id]}
                if parseable else {"state": "unparsable"})
    assert kept == {
        "id": "Directory_CA_event", "activityDateTime": "2026-11-20T10:00:00Z",
        "activityDisplayName": "Update conditional access policy", "category": "Policy", "result": "success",
        "targetResources": [{"id": policy_id, "ca_exclusion_diff": expected}],
    }
    assert breach.sanitise_audit_row(kept) == kept
    writer = AuditWriter(tmp_path, "ci", run_name="ca-live")
    raw = writer.write_raw("security", collected.payload)
    chunk = writer.write_chunk_records("security", "directoryAudits", 1, [event])
    assert json.loads(raw.read_text(encoding="utf-8"))["directoryAudits"]["value"] == [kept]
    assert json.loads(chunk.read_text(encoding="utf-8")) == kept

    # Replaying Graph-shaped evidence must also minimise the ordinary directory sample, which can contain the same event.
    sample_path = tmp_path / "ca.json"
    sample_path.write_text(json.dumps({"security": {"breachAudits": {**section, "value": [event]},
                                                  "directoryAudits": {"value": [event]}}}), encoding="utf-8")
    assert cli.main(["--tenant-name", "ci", "--offline", "--sample", str(sample_path), "--as-of", "2026-11-29",
                     "--run-name", "ca", "--out", str(tmp_path)]) == 0
    run = tmp_path / "ci-ca"
    normal = json.loads((run / "normalized" / "breach_audit_events.json").read_text(encoding="utf-8"))
    row = next(r for r in normal["records"] if r["kind"] == "breach_audit_event")
    assert row["ca_exclusion_diffs"] == [{**expected, "policy_id": policy_id}]
    assert "modified_properties" not in row
    for path in (raw, chunk, run / "raw/sample_input.json", run / "normalized/breach_audit_events.json",
                 run / "normalized/security_directory_audit_events.json"):
        contents = path.read_text(encoding="utf-8")
        for text in ("Private policy title", "Private actor name", "Private target name", "Unrelated property",
                     "private grant configuration", "private other value", "private malformed text", "oldValue", "newValue"):
            assert text not in contents


def test_default_window_is_breach_window_days_before_now() -> None:
    client = _AuditClient()
    section = _run(client, breach_window_days=7).payload["breachAudits"]
    from datetime import datetime

    start = datetime.fromisoformat(section["window_start"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(section["window_end"].replace("Z", "+00:00"))
    assert (end - start).days == 7


def test_wrong_or_empty_activity_list_reads_not_assessed_and_sends_nothing() -> None:
    for requested in ([], ["Delete everything", "x' or 1 eq 1 or activityDisplayName eq 'y"]):
        client = _AuditClient()
        result = _run(client, breach_audit_activities=requested)
        assert client.filters == []
        assert result.payload["breachAudits"]["not_assessed_reason"] == "no_valid_activities"
        row = next(r for r in result.coverage if r["name"] == "breachAudits")
        assert row["status"] == "failed"
        records = build_normalized_snapshot(
            tenant_name="t", run_id="r", collector_payloads={"security": result.payload}
        )["breach_audit_events"]["records"]
        assert _window(records)["state"] == "not_assessed" and _window(records)["reason"] == "no_valid_activities"


def test_blocked_read_is_partial_and_rows_are_deduplicated() -> None:
    class OverlappingAuditClient(_AuditClient):
        def get_all(self, path, params=None):  # noqa: ANN001
            rows = super().get_all(path, params)
            if path == "/auditLogs/directoryAudits" and "'Add partner to company'" in (params or {}).get("$filter", ""):
                return [{**DOMAIN_EVENT, "result": "failure"}, *rows]
            return rows

    client = OverlappingAuditClient(fail={"Verify domain"})
    result = _run(client)
    # Only the breach row is partial: the collector (and the sign-in and directory-audit rules) is not.
    assert result.status == "ok" and "breach audit read partial" in result.message
    assert next(r for r in result.coverage if r["name"] == "breachAudits")["status"] == "partial"
    section = result.payload["breachAudits"]
    assert [a["status"] for a in section["activities"]].count("failed") == 1
    assert [item["id"] for item in section["value"]] == [
        "x-1-0", "x-2-0", "x-3-0", "x-4-0", "x-5-0", "x-6-0", "x-7-0", "x-8-0", "x-10-0",
        "Directory_evt-1", "x-12-0", "x-13-0", "x-14-0",
    ]
    original = next(item for item in section["value"] if item["id"] == DOMAIN_EVENT["id"])
    assert original["result"] == DOMAIN_EVENT["result"]
    row = next(r for r in result.coverage if r["name"] == "breachAudits")
    assert section["item_count"] == row["item_count"] == len(section["value"]) == 13
    assert sum(activity["item_count"] for activity in section["activities"]) == 14
    assert row["status"] == "partial" and "Verify domain" in row["error"]


def test_read_cut_at_the_row_cap_is_a_coverage_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "BREACH_AUDIT_MAX_ROWS", 2)
    result = _run(_AuditClient(rows_per_call=5))
    row = next(r for r in result.coverage if r["name"] == "breachAudits")
    assert row["collection_truncated"] is True and row["status"] == "partial"
    assert result.payload["breachAudits"]["collection_truncated"] is True


def test_normalised_events_keep_values_only_for_pinned_properties() -> None:
    result = _run(_AuditClient(), entra_retention_days=30)
    records = build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"security": result.payload}
    )["breach_audit_events"]["records"]
    window, events = _window(records), [r for r in records if r["kind"] == "breach_audit_event"]
    section = result.payload["breachAudits"]
    assert (window["window_start"], window["window_end"], window["state"]) == (
        section["window_start"],
        section["window_end"],
        "read",
    )
    event = next(r for r in events if r["id"] == "Directory_evt-1")
    assert event["initiator_id"] == "user-1" and event["initiator_type"] == "user"
    assert event["target_ids"] == ["domain-1"]
    by_name = {p["name"]: p for p in event["modified_properties"]}
    assert by_name["IssuerUri"]["new_value"] == '"https://sts.evil.example/adfs"'
    assert by_name["SigningCertificate"] == {"name": "SigningCertificate"}
    assert "someone@example.test" not in json.dumps(records)


def test_offline_replay_writes_the_section_with_its_window(tmp_path: Path) -> None:
    section = {
        "value": [DOMAIN_EVENT],
        "window_start": "2026-11-01T00:00:00Z",
        "window_end": "2026-11-29T00:00:00Z",
        "activities": [],
        "collection_truncated": False,
    }
    sample = {"security": {"breachAudits": section, "signIns": {"value": []}}}
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    rc = cli.main(
        ["--tenant-name", "ci", "--offline", "--sample", str(sample_path), "--as-of", "2026-11-29",
         "--run-name", "b1", "--out", str(tmp_path)]
    )
    assert rc == 0
    run = tmp_path / "ci-b1"
    records = json.loads((run / "normalized" / "breach_audit_events.json").read_text(encoding="utf-8"))["records"]
    assert _window(records)["window_start"] == "2026-11-01T00:00:00Z" and _window(records)["state"] == "read"
    assert any(r.get("id") == "Directory_evt-1" for r in records)
    validation = json.loads((run / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"], validation["issues"]


def test_retention_bounds_coverage_and_an_unknown_licence_reads_seven_days() -> None:
    result = _run(_AuditClient())  # 30-day default window, no licence evidence
    free = result.payload["breachAudits"]
    assert (free["retention_days"], free["retention_basis"], free["retention_limited"]) == (7, "default", True)
    assert free["covered_start"] > free["window_start"]
    row = next(r for r in result.coverage if r["name"] == "breachAudits")
    assert result.status == "ok" and row["status"] == "partial" and "retention is 7 days" in row["error"]
    window = _window(build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"security": result.payload})
                     ["breach_audit_events"]["records"])
    assert window["state"] == "partial" and window["retention_days"] == 7

    premium = {"subscribedSkus": {"value": [{"servicePlans": [{"servicePlanName": "AAD_PREMIUM_P2", "provisioningStatus": "Success"}]}]}}
    assert breach.entra_retention_days(premium) == 30
    assert breach.entra_retention_days({"subscribedSkus": {"error": "denied"}}) == breach.entra_retention_days(None) == 7
    kept = _run(_AuditClient(), entra_retention_days=30)
    assert kept.payload["breachAudits"]["retention_limited"] is False and kept.status == "ok"
    assert next(r for r in kept.coverage if r["name"] == "breachAudits")["status"] == "ok"
    assert _run(_AuditClient(), breach_window_days=7).status == "ok"


def test_misspelled_requested_activity_is_a_failed_stream_never_dropped() -> None:
    client = _AuditClient()
    result = _run(client, breach_audit_activities=["Verify domain", "Verfiy domain"], entra_retention_days=30)
    assert len(client.filters) == 1
    typo = next(a for a in result.payload["breachAudits"]["activities"] if a["activity"] == "Verfiy domain")
    assert typo["status"] == "failed" and typo["error_class"] == "unknown_activity"
    row = next(r for r in result.coverage if r["name"] == "breachAudits")
    assert row["status"] == "partial"


def test_raw_evidence_keeps_only_allowlisted_fields() -> None:
    row = {**DOMAIN_EVENT, "ipAddress": "203.0.113.9", "additionalDetails": [{"key": "k", "value": "v"}]}

    class _Rich(_AuditClient):
        def get_all(self, path, params=None):  # noqa: ANN001
            return [row] if "Set federation settings on domain" in (params or {}).get("$filter", "") else []

    payload = _run(_Rich(), entra_retention_days=30).payload["breachAudits"]
    text = json.dumps(payload)
    for leaked in ("someone@example.test", "contoso.example", "MIIB-secret-looking-blob", "203.0.113.9", "additionalDetails"):
        assert leaked not in text
    kept = payload["value"][0]
    assert kept["initiatedBy"] == {"user": {"id": "user-1"}}
    props = {p["displayName"]: p for p in kept["targetResources"][0]["modifiedProperties"]}
    assert props["IssuerUri"]["newValue"] == '"https://sts.evil.example/adfs"' and props["SigningCertificate"] == {"displayName": "SigningCertificate"}


def test_offline_sample_copy_is_cut_to_the_same_allowlist(tmp_path: Path) -> None:
    section = {"value": [DOMAIN_EVENT], "window_start": "2026-11-01T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", "activities": []}
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"security": {"breachAudits": section, "signIns": {"value": []}}}), encoding="utf-8")
    assert cli.main(["--tenant-name", "ci", "--offline", "--sample", str(sample_path), "--as-of", "2026-11-29",
                     "--run-name", "r1", "--out", str(tmp_path)]) == 0
    copied = (tmp_path / "ci-r1" / "raw" / "sample_input.json").read_text(encoding="utf-8")
    for leaked in ("someone@example.test", "contoso.example", "MIIB-secret-looking-blob"):
        assert leaked not in copied
    assert "https://sts.evil.example/adfs" in copied


def test_default_start_follows_the_effective_end_and_bad_bounds_read_nothing() -> None:
    client = _AuditClient()
    section = _run(client, until="2026-06-30T00:00:00Z", breach_window_days=10, entra_retention_days=3650).payload["breachAudits"]
    assert (section["window_start"], section["window_end"]) == ("2026-06-20T00:00:00Z", "2026-06-30T00:00:00Z")
    assert all("activityDateTime ge 2026-06-20T00:00:00Z" in f for f in client.filters)
    for since, until in (("2026-11-29T00:00:00Z", "2026-11-01T00:00:00Z"), ("not a date", None), ("2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z")):
        client = _AuditClient()
        result = _run(client, since=since, until=until)
        assert client.filters == []
        assert result.payload["breachAudits"]["not_assessed_reason"] == "invalid_window"
        assert next(r for r in result.coverage if r["name"] == "breachAudits")["status"] == "failed"
    only_since = _run(_AuditClient(), since="2026-11-01T00:00:00Z").payload["breachAudits"]
    assert only_since["window_start"] == "2026-11-01T00:00:00Z" and only_since["window_end"] > only_since["window_start"]


def test_resume_reruns_security_unless_the_saved_read_covers_the_breach_window(tmp_path: Path) -> None:
    from azure_tenant_audit.output import AuditWriter

    writer = AuditWriter(tmp_path, "t", run_name="x")
    ok = {"status": "ok", "since": None, "until": None}

    def carried(section: dict | None, days: int) -> bool:
        writer.write_raw("security", {"signIns": {"value": []}, **({"breachAudits": section} if section is not None else {})})
        return "security" in cli._resume_carried_collectors(
            writer, {"security": ok}, windowed={"security"}, breach_window_days=days
        )

    saved = _run(_AuditClient(), breach_window_days=30).payload["breachAudits"]
    assert saved["breach_window_days"] == 30
    assert carried(saved, 30) and carried({**saved, "breach_window_days": 90}, 30)
    assert not carried(saved, 90)  # only --breach-window-days changed: the shorter saved read is re-run
    assert not carried({k: v for k, v in saved.items() if k != "breach_window_days"}, 30)


@pytest.mark.parametrize(
    "value",
    [
        {"initiatedBy": {"user": {"userPrincipalName": "zq7731.admin@example.test"}}},
        "zq7731.admin@example.test",
        [{"initiatedBy": {"user": {"userPrincipalName": "zq7731.admin@example.test"}}}],
    ],
)
def test_malformed_offline_breach_audits_never_reach_the_bundle(tmp_path: Path, value) -> None:  # noqa: ANN001
    section = {"value": value, "window_start": "2026-11-01T00:00:00Z", "window_end": "2026-11-29T00:00:00Z",
               "activities": [{"activity": "Verify domain", "status": "ok", "error_class": "zq7731.admin@example.test"}],
               "note": "zq7731.admin@example.test", "error": "denied for zq7731.admin@example.test"}
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps({"security": {"breachAudits": section, "signIns": {"value": []}}}), encoding="utf-8")
    # The section names an error and a stream error class that is free text: whatever its value, it replays as the
    # failed read it was (a blocker, exit 1) and, not in the collector's shape, reads not assessed.
    rc = cli.main(["--tenant-name", "ci", "--offline", "--sample", str(sample_path), "--as-of", "2026-11-29",
                   "--run-name", "m1", "--out", str(tmp_path / "out")])
    assert rc == 1
    run = tmp_path / "out" / "ci-m1"
    for path in run.rglob("*"):
        if path.is_file():
            assert "zq7731" not in path.read_text(encoding="utf-8", errors="replace"), path
    records = json.loads((run / "normalized" / "breach_audit_events.json").read_text(encoding="utf-8"))["records"]
    window = _window(records)
    assert (window["state"], window["reason"]) == ("not_assessed", "malformed_section")
    # The same rows in an otherwise well-formed section: the bad row is counted, never kept or copied.
    clean = {"value": value, "window_start": "2026-11-01T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", "activities": []}
    kept = breach.sanitise_audit_section(clean)
    assert "zq7731" not in json.dumps(kept)
    if isinstance(value, list):
        assert kept["malformed_rows"] == 1 and "not_assessed_reason" not in kept
    else:
        assert kept["not_assessed_reason"] == "malformed_value"
    # A non-object section is replaced, never copied.
    assert breach.sanitise_audit_section("zq7731.admin@example.test") == {
        "value": [], "not_assessed_reason": "malformed_section", "error_class": "malformed_response"}


def test_a_live_stream_with_a_non_list_value_is_a_failed_stream_and_id_less_rows_are_counted(monkeypatch) -> None:  # noqa: ANN001
    real = security.run_graph_endpoints

    def fake(collector, client, specs, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        payload, coverage = real(collector, client, specs, *args, **kwargs)
        first = next(iter(specs))
        payload[first] = {"value": {"initiatedBy": {"user": {"userPrincipalName": "leaked.admin@example.test"}}}}
        return payload, coverage

    monkeypatch.setattr(security, "run_graph_endpoints", fake)
    client = _AuditClient()
    client_rows = client.get_all
    client.get_all = lambda path, params=None: [*client_rows(path, params), {"activityDisplayName": "no id"}]  # noqa: E731
    result = _run(client, entra_retention_days=30, breach_audit_activities=["Consent to application", "Update application"])
    section = result.payload["breachAudits"]
    assert "leaked.admin" not in json.dumps(section)
    first = section["activities"][0]
    assert (first["status"], first["error_class"]) == ("failed", "malformed_response")
    assert section["malformed_rows"] == 1
    assert result.status == "ok" and next(r for r in result.coverage if r["name"] == "breachAudits")["status"] == "partial"


@pytest.mark.parametrize("malformed_stream", [0, 1])
def test_all_failed_breach_streams_report_the_first_classified_error(monkeypatch, malformed_stream: int) -> None:
    real = security.run_graph_endpoints
    activities = ["Consent to application", "Update application"]
    permission_failure = activities[1 - malformed_stream]

    def with_malformed_reply(collector, client, specs, *args, **kwargs):
        payload, coverage = real(collector, client, specs, *args, **kwargs)
        if set(specs) == {"breachAudits.0", "breachAudits.1"}:
            payload[f"breachAudits.{malformed_stream}"] = {"value": {}}
        return payload, coverage

    monkeypatch.setattr(security, "run_graph_endpoints", with_malformed_reply)
    result = _run(_AuditClient(fail={permission_failure}), entra_retention_days=30, breach_audit_activities=activities)

    section = result.payload["breachAudits"]
    coverage = next(row for row in result.coverage if row["name"] == "breachAudits")
    classes = ["insufficient_permissions", "insufficient_permissions"]
    classes[malformed_stream] = "malformed_response"
    assert section["value"] == []
    assert [(row["activity"], row["status"], row["error_class"]) for row in section["activities"]] == [
        (activity, "failed", error_class) for activity, error_class in zip(activities, classes, strict=True)
    ]
    assert (coverage["status"], coverage["error_class"], section["error_class"]) == ("failed", classes[0], classes[0])
    assert coverage["error"] == section["error"]


def test_an_unknown_licence_is_labelled_a_default_not_a_licence() -> None:
    extra = cli._collector_extra("security", {}, None, None)
    section = _run(_AuditClient(), **extra).payload["breachAudits"]
    assert (section["retention_days"], section["retention_basis"]) == (7, "default")
    failed = cli._collector_extra("security", {"licensing": {"subscribedSkus": {"error": "denied"}}}, None, None)
    assert _run(_AuditClient(), **failed).payload["breachAudits"]["retention_basis"] == "default"
    free = {"licensing": {"subscribedSkus": {"value": [{"servicePlans": [{"servicePlanName": "EXCHANGE_S_STANDARD"}]}]}}}
    section = _run(_AuditClient(), **cli._collector_extra("security", free, None, None)).payload["breachAudits"]
    assert (section["retention_days"], section["retention_basis"]) == (7, "licence")
    premium = {"licensing": {"subscribedSkus": {"value": [{"servicePlans": [{"servicePlanName": "AAD_PREMIUM"}]}]}}}
    section = _run(_AuditClient(), **cli._collector_extra("security", premium, None, None)).payload["breachAudits"]
    assert (section["retention_days"], section["retention_basis"]) == (30, "licence")


def test_an_ordinary_directory_audit_event_keeps_values_only_where_a_rule_reads_them() -> None:
    from azure_tenant_audit.data_minimisation import minimise_user_text
    from azure_tenant_audit.normalize import build_normalized_snapshot

    def event(event_id: str, activity: str, prop: str, value: str) -> dict:
        return {
            "id": event_id, "activityDateTime": "2026-09-20T08:00:00Z", "activityDisplayName": activity,
            "category": "UserManagement", "result": "success",
            "initiatedBy": {"user": {"id": "u-1", "userPrincipalName": "admin@example.com"}},
            "additionalDetails": [{"key": "note", "value": "+44 20 7946 0001"}],
            "targetResources": [{"id": "u-2", "type": "User", "modifiedProperties": [
                {"displayName": prop, "oldValue": "[]", "newValue": value}]}],
        }

    section = {"value": [event("e-1", "Update user", "MobilePhone", '["+44 20 7946 0000"]'),
                         event("e-2", "Add member to role", "Role.DisplayName", '"Global Administrator"')]}
    written = minimise_user_text({"directoryAudits": section})
    assert minimise_user_text(written) == written
    snapshot = build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"security": {"directoryAudits": section}},
        diagnostics=[], result_rows=[], coverage_rows=[],
    )
    for text in (json.dumps(written), json.dumps(snapshot)):
        assert "7946" not in text
        assert "MobilePhone" in text and "Global Administrator" in text and "admin@example.com" in text


def test_an_access_check_reads_a_few_events_of_each_activity() -> None:
    """It read up to 5,000 events for each of the pinned activities, five to a page."""
    from azure_tenant_audit.collection_gaps import sample_only

    class Paged(_AuditClient):
        """Hands out rows one by one and counts them."""

        def __init__(self) -> None:
            super().__init__(rows_per_call=1000)
            self.handed_out = 0

        def iter_items(self, path, params=None, result_limit=None):  # noqa: ANN001, ANN202
            for row in self.get_all(path, params)[:result_limit]:
                self.handed_out += path == "/auditLogs/directoryAudits"
                yield row

    activities = len(security.BREACH_AUDIT_ACTIVITIES)
    client = Paged()
    with sample_only():
        result = _run(client, top=5, page_size=5, **cli._collector_extra("security", {}, None, None))
    assert client.handed_out <= activities * 6
    # What it left out is a sample, neither a gap nor a complete read.
    audits = next(row for row in result.coverage if row["name"] == security.BREACH_AUDIT_SECTION)
    assert audits["bounded_sample"] is True and audits["error_class"] in {None, "incomplete_evidence"}
    client = Paged()
    _run(client, top=5, page_size=5, **cli._collector_extra("security", {}, None, None))
    assert client.handed_out > activities * 900, "a run reads every event, whatever --top says"
