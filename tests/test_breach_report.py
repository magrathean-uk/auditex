"""Breach sweep report block (B6): found, clear and not assessed per signal, the schema, the renderers, the MCP cap."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema
import pytest

from auditex import cli as product_cli
from auditex.mcp_server import (
    SUMMARY_RESPONSE_BUDGET_BYTES,
    _cap_summary,
    _compact_breach_sweep,
    summarize_run_raw,
)
from auditex.reporting import render_report
from azure_tenant_audit import breach
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.breach import report as breach_report
from azure_tenant_audit.breach.report import SECTION_COLLECTORS, build_breach_sweep
from azure_tenant_audit.evidence_refs import resolve_json_pointer

REPO = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((REPO / "schemas" / "report_pack.schema.json").read_text(encoding="utf-8"))
M365_SAMPLE = REPO / "examples" / "demo_tenant" / "demo_tenant.json"
GOOGLE_SAMPLE = REPO / "examples" / "google_workspace_sample.json"


def _ledger(*collectors: str, status: str = "complete_exact_scope", **overrides: str) -> list[dict]:
    return [{"collector": name, "coverage_status": overrides.get(name, status)} for name in collectors]


def _section(*records: dict) -> dict:
    return {"kind": "section", "records": list(records)}


M365_COLLECTORS = ("app_consent", "app_credentials", "identity", "mailbox_forwarding", "exchange_policy",
                   "domains_hybrid", "security", "conditional_access", "cross_tenant_access")
# What every run writes beside its sections, empty ones included.
TRANSPORT_RULES_READ = {"normalization_coverage": _section(
    {"source": "exchange_policy.transportRules", "collection_status": "collected", "complete": True})}
M365_SNAPSHOT = {
    **{name: _section()
       for name in ("application_consents", "application_credential_objects", "service_principal_credential_objects",
                    "service_principals", "role_assignments", "inbox_rule_objects", "mailbox_setting_objects",
                    "exchange_policy_objects", "domain_hybrid_objects", "policies")},
    **TRANSPORT_RULES_READ,
}


def _signals(block: dict) -> dict[str, dict]:
    return {row["id"]: row for row in block["signals"]}


def _finding(rule_id: str, status: str = "open") -> dict:
    return {"id": f"{rule_id}:x", "rule_id": rule_id, "status": status}


def test_sweep_evaluates_overlapping_coverage_checks_once_in_order(monkeypatch) -> None:
    calls = []
    instant = datetime(2026, 1, 1, tzinfo=UTC)

    def first(snapshot, *, window_days, now):
        calls.append(("first", snapshot, window_days, now))
        return {"rule.a": "initial_gap"}, {"rule.a": "a_partial", "rule.b": "b_partial"}

    def second(snapshot, *, window_days, now):
        calls.append(("second", snapshot, window_days, now))
        return {"rule.a": "updated_gap"}, {}

    common = {"provider": "m365", "wave": 1}
    signals = [
        {**common, "id": "synthetic.mapped", "supporting_rule_ids": ["rule.a"]},
        {**common, "id": "synthetic.both", "rule_ids": ["rule.b", "rule.a"]},
        {**common, "id": "synthetic.unmapped", "rule_ids": ["rule.c"]},
    ]
    monkeypatch.setattr(breach_report, "catalogue", lambda provider: signals)
    monkeypatch.setattr(breach_report, "coverage_checks", lambda provider: (first, second))

    block = build_breach_sweep(provider="m365", findings=[], normalized_snapshot={}, coverage_ledger=[],
                               window_days=14, now=instant)
    assert calls == [("first", {}, 14, instant), ("second", {}, 14, instant)]
    assert [(row["id"], row["status"], row["limits"]) for row in block["signals"]] == [
        ("synthetic.mapped", "not_assessed", ["updated_gap", "rule.a:updated_gap"]),
        ("synthetic.both", "partial", [
            "updated_gap", "a_partial", "b_partial", "rule.a:updated_gap", "rule.b:b_partial"]),
        ("synthetic.unmapped", "clear", []),
    ]


def test_every_signal_reads_found_clear_or_not_assessed_and_a_waiver_clears_it() -> None:
    kwargs = {"provider": "m365", "normalized_snapshot": M365_SNAPSHOT, "coverage_ledger": _ledger(*M365_COLLECTORS)}
    clear = build_breach_sweep(findings=[], **kwargs)
    assert {row["id"] for row in clear["signals"]} == {s["id"] for s in breach.catalogue("m365")}
    states = _signals(clear)
    # Each active audit-backed signal needs a saved audit read.
    assert states["m365.app_credential"]["reason"] == "section_absent"
    assert states["m365.consent_grant"]["reason"] == "section_absent"
    assert states["m365.domain_federation"]["reason"] == "section_absent"
    assert states["m365.partner_relationship"]["reason"] == "section_absent"
    assert states["m365.cross_tenant_sync"]["reason"] == "sync_section_absent"
    assert states["m365.federation_configuration"]["reason"] == "section_absent"
    assert states["m365.inbox_rule_deletes_security_sender"]["status"] == "clear"
    assert clear["counts"] == {"found": 0, "clear": 3, "partial": 0, "not_assessed": 6}

    found = build_breach_sweep(findings=[_finding("breach.sp_credential_added")], **kwargs)
    row = _signals(found)["m365.app_credential"]
    assert (row["status"], row["finding_ids"], row["finding_count"]) == ("found", ["breach.sp_credential_added:x"], 1)

    covered = {**kwargs, "normalized_snapshot": _application_audit_snapshot(), "now": AS_OF}
    waived = build_breach_sweep(findings=[_finding("breach.sp_credential_added", "accepted_risk")], **covered)
    row = _signals(waived)["m365.app_credential"]
    # The signal has nothing open, and the row says that a finding was accepted.
    assert (row["status"], row["reason"], row["finding_count"], row["limits"]) == ("clear", None, 0, ["waived_findings:1"])
    assert row["accepted_finding_count"] == 1 and "accepted_finding_count" not in states["m365.app_credential"]
    jsonschema.Draft202012Validator(SCHEMA["properties"]["breach_sweep"]).validate(waived)
    lines = breach_report.render_markdown_lines(waived, inline=str)
    assert "- m365.app_credential: clear; 1 waived finding(s)" in lines
    compact = {item["id"]: item for item in _compact_breach_sweep(waived)["signals"]}
    assert compact["m365.app_credential"]["accepted_finding_count"] == 1
    assert "accepted_finding_count" not in compact["m365.consent_grant"]


def test_missing_or_incomplete_evidence_is_never_clear() -> None:
    audit_snapshot = _application_audit_snapshot()

    def state(ledger: list[dict], snapshot: dict = audit_snapshot) -> dict:
        block = build_breach_sweep(
            provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger, now=AS_OF
        )
        return _signals(block)["m365.consent_grant"]

    base = [c for c in M365_COLLECTORS if c != "app_consent"]
    assert state(_ledger(*base))["reason"] == "collector_not_run"
    assert state(_ledger(*M365_COLLECTORS, app_consent="blocked_permission"))["reason"] == "collector_blocked:app_consent"
    assert state(_ledger(*M365_COLLECTORS, app_consent="failed_runtime"))["reason"] == "collector_failed:app_consent"
    partial = state(_ledger(*M365_COLLECTORS, app_consent="partial_success"))
    assert (partial["status"], partial["reason"]) == ("partial", "collector_partial:app_consent")
    # An empty section is not written to a snapshot: a collector that finished in full read it, empty.
    assert state(_ledger(*M365_COLLECTORS), {k: v for k, v in audit_snapshot.items() if k != "service_principals"})[
        "status"] == "clear"
    # With no ledger at all an absent section proves nothing.
    absent = build_breach_sweep(provider="m365", findings=[], normalized_snapshot={}, coverage_ledger=[])
    assert absent is None or _signals(absent)["m365.consent_grant"]["reason"] == "section_absent"
    # A partial read that still found something is a found, and the gap stays listed.
    block = build_breach_sweep(
        provider="m365", findings=[_finding("breach.unverified_app_high_scope_consent")], normalized_snapshot=M365_SNAPSHOT,
        coverage_ledger=_ledger(*M365_COLLECTORS, app_consent="partial_success"),
    )
    row = _signals(block)["m365.consent_grant"]
    assert row["status"] == "found" and "collector_partial:app_consent" in row["limits"]
    # A run that never looked at any breach evidence carries no block.
    assert build_breach_sweep(provider="m365", findings=[], normalized_snapshot={}, coverage_ledger=_ledger("teams")) is None


AS_OF = datetime(2026, 11, 29, tzinfo=UTC)
ACTIVITIES = sorted(
    {name for rule in breach.domains.ACTIVITIES.values() for name in rule}
)
APP_ACTIVITIES = [name for signal in ("m365.consent_grant", "m365.app_credential")
                  for name in breach.signal_parameters(signal)["audit_activities"]]


def _window(*, days: int = 30, retention: int | None = 30, state: str = "read", streams: list[str] | None = None,
            failed: tuple[str, ...] = (), reason: str | None = None, truncated: bool = False) -> dict:
    end = datetime(2026, 11, 29, tzinfo=UTC)
    start = end - timedelta(days=days)
    covered = max(start, end - timedelta(days=retention)) if retention else start
    names = ACTIVITIES if streams is None else streams
    record = {
        "kind": "breach_audit_window", "window_start": start.isoformat(), "window_end": end.isoformat(),
        "covered_start": covered.isoformat(), "state": state, "reason": reason,
        "activities": [{"activity": name, "status": "failed" if name in failed else "ok", "item_count": 0,
                        **({"collection_truncated": True} if truncated else {})} for name in names],
    }
    if retention:
        record["retention_days"] = retention
    return record


def _application_audit_snapshot() -> dict:
    return {**M365_SNAPSHOT, "breach_audit_events": _section(_window(streams=APP_ACTIVITIES))}


@pytest.mark.parametrize("signal_id", ["m365.consent_grant", "m365.app_credential"])
@pytest.mark.parametrize(
    ("days", "retention", "truncated_stream", "expected_consent", "expected_credential"),
    [
        (30, 7, None,
         ("partial", "audit_span_short:7", ["audit_span_short:7", "breach.consent_granted_recent:audit_span_short:7"]),
         ("partial", "audit_span_short:7", ["audit_span_short:7", "breach.app_credential_added:audit_span_short:7",
                                             "breach.federated_credential_added:audit_span_short:7"])),
        (3, 30, None,
         ("partial", "audit_span_short:3", ["audit_span_short:3", "breach.consent_granted_recent:audit_span_short:3"]),
         ("partial", "audit_span_short:3", ["audit_span_short:3", "breach.app_credential_added:audit_span_short:3",
                                             "breach.federated_credential_added:audit_span_short:3"])),
        (30, 30, "Update service principal", ("clear", None, []),
         ("partial", "collector_partial", ["collector_partial", "breach.app_credential_added:collector_partial",
                                            "breach.federated_credential_added:collector_partial"])),
        (30, 30, "Update application \u2013 Certificates and secrets management ", ("clear", None, []),
         ("partial", "collector_partial", ["collector_partial", "breach.app_credential_added:collector_partial"])),
        (30, 30, "Consent to application",
         ("partial", "collector_partial", ["collector_partial", "breach.consent_granted_recent:collector_partial"]),
         ("clear", None, [])),
    ],
    ids=["retention-7", "window-3", "service-principal-truncated", "secrets-truncated", "consent-truncated"],
)
def test_application_audit_report_requires_complete_rule_coverage(
    days, retention, truncated_stream, expected_consent, expected_credential, signal_id,
) -> None:
    window = _window(days=days, retention=retention, streams=APP_ACTIVITIES)
    if truncated_stream is not None:
        window.update(state="partial", collection_truncated=True)
        stream = next(row for row in window["activities"] if row["activity"] == truncated_stream)
        stream.update(collection_truncated=True, item_count=5000)
    elif retention == 7:
        window.update(state="partial", retention_limited=True)
    snapshot = {**M365_SNAPSHOT, "breach_audit_events": _section(window)}
    block = build_breach_sweep(
        provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=_ledger(*M365_COLLECTORS),
        window_days=30, now=AS_OF,
    )
    row = _signals(block)[signal_id]
    expected = {"m365.consent_grant": expected_consent, "m365.app_credential": expected_credential}
    assert (row["status"], row["reason"], row["limits"]) == expected[signal_id]


def _m365_domains(window: dict, ledger: list[dict] | None = None, now: datetime = AS_OF) -> dict:
    block = build_breach_sweep(
        provider="m365", findings=[], normalized_snapshot={**M365_SNAPSHOT, "breach_audit_events": _section(window)},
        coverage_ledger=ledger or _ledger(*M365_COLLECTORS), window_days=30, now=now,
    )
    return {"row": _signals(block)["m365.domain_federation"], "block": block}


@pytest.mark.parametrize(
    ("window", "findings", "expected"),
    [
        (_window(streams=["Add partner to company"]), [], ("clear", None, [], [])),
        (_window(streams=[]), [], ("not_assessed", "activity_streams_absent", [],
                                  ["activity_streams_absent", "breach.partner_added_recent:activity_streams_absent"])),
        (_window(days=7, streams=["Add partner to company"]), [], ("not_assessed", "audit_span_short:7", [],
                                                                ["audit_span_short:7", "breach.partner_added_recent:audit_span_short:7"])),
        (
            _window(truncated=True, streams=["Add partner to company"]),
            [],
            ("partial", "collection_truncated", [], ["collection_truncated", "breach.partner_added_recent:collection_truncated"]),
        ),
        (
            _window(days=7, streams=["Add partner to company"]),
            [_finding("breach.partner_added_recent")],
            ("found", None, ["breach.partner_added_recent:x"],
             ["audit_span_short:7", "breach.partner_added_recent:audit_span_short:7"]),
        ),
        (_window(streams=["Add partner to company"]), [_finding("breach.partner_added_recent", "accepted_risk")],
         ("clear", None, [], ["waived_findings:1"])),
    ],
)
def test_active_wave_two_partner_signal_uses_its_audit_stream_and_findings(window, findings, expected) -> None:
    block = build_breach_sweep(provider="m365", findings=findings,
                               normalized_snapshot={"breach_audit_events": _section(window)},
                               coverage_ledger=_ledger("security", "cross_tenant_access"), now=AS_OF)
    row = _signals(block)["m365.partner_relationship"]
    assert (row["status"], row["reason"], row["finding_ids"], row["limits"]) == expected


def test_partner_context_pack_is_additive_and_renders_without_partner_identifiers(tmp_path: Path) -> None:
    payload = json.loads(M365_SAMPLE.read_text(encoding="utf-8"))
    payload["cross_tenant_access"] = {"partnerConfigurations": {"value": [
        {"tenant_id": "12345678-1111-1111-1111-111111111111", "is_service_provider": True},
        {"tenant_id": "12345678-2222-2222-2222-222222222222", "is_service_provider": "false"},
        {"tenant_id": "12345678-3333-3333-3333-333333333333", "is_service_provider": False},
        {"tenant_id": "12345678-4444-4444-4444-444444444444", "is_service_provider": True},
    ]}}
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps(payload), encoding="utf-8")
    assert engine_cli.main(["--offline", "--sample", str(sample), "--tenant-name", "t", "--run-name", "m",
                            "--out", str(tmp_path), "--as-of", "2026-11-01"]) == 0
    run = tmp_path / "t-m"
    pack = json.loads((run / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    row = _signals(pack["breach_sweep"])["m365.partner_relationship"]
    message = "service-provider partner configured; this alone does not prove an active GDAP/DAP grant"
    resolved_ids = []
    for entry in row["context_rows"]:
        artifact = json.loads((run / entry["artifact_path"]).read_text(encoding="utf-8"))
        resolved, partner = resolve_json_pointer(artifact, entry["json_pointer"])
        assert resolved and partner["is_service_provider"] is True
        resolved_ids.append(partner["tenant_id"])
    assert resolved_ids == ["12345678-1111-1111-1111-111111111111", "12345678-4444-4444-4444-444444444444"]
    assert row["context_rows"] == [
        {"artifact_path": "normalized/cross_tenant_partner_objects.json", "json_pointer": "/records/0", "message": message},
        {"artifact_path": "normalized/cross_tenant_partner_objects.json", "json_pointer": "/records/3", "message": message},
    ]
    assert (row["status"], row["reason"], row["finding_count"], row["finding_ids"]) == ("not_assessed", "section_absent", 0, [])
    assert "12345678-" not in json.dumps(pack["breach_sweep"])
    validator = jsonschema.Draft202012Validator(SCHEMA)
    validator.validate(pack)
    for format_name in ("md", "html"):
        report = render_report(run_dir=str(run), format_name=format_name, profile="local")
        rendered = Path(report["output_path"]).read_text(encoding="utf-8")
        assert message in rendered
        if format_name == "md":
            assert "normalized/cross_tenant_partner_objects.json#/records/0" in rendered
        else:
            assert "normalized/cross_tenant_partner_objects.json" in rendered and "/records/0" in rendered
    malformed = dict(row["context_rows"][0], json_pointer=123)
    row["context_rows"] = [malformed]
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(pack)
    row["context_rows"] = [{"json_pointer": "/cross_tenant_partner_objects/records/0", "message": message}]
    validator.validate(pack)
    del row["context_rows"]
    validator.validate(pack)


def test_the_m365_audit_status_comes_from_the_window_record_and_the_domain_rules() -> None:
    clear = _m365_domains(_window())
    assert clear["row"]["status"] == "clear" and clear["block"]["audit_span"]["days"] == 30
    assert clear["block"]["audit_span"]["complete"] is True

    # Entra Free keeps 7 days: the read is partial, and the reason names the retention.
    limited = _m365_domains(_window(retention=7, state="partial"))
    assert (limited["row"]["status"], limited["row"]["reason"]) == ("partial", "retention_limited:7")
    assert limited["block"]["audit_span"] == {**limited["block"]["audit_span"], "days": 7, "retention_days": 7, "complete": False}

    # A pinned stream missing from the read is partial, never clear.
    missing = _m365_domains(_window(streams=ACTIVITIES[1:]))
    assert (missing["row"]["status"], missing["row"]["reason"]) == ("partial", "activity_stream_missing")

    # One rule's streams all failed, the other read: the signal is judged on less than asked.
    one_failed = _m365_domains(_window(state="partial", failed=tuple(breach.domains.ACTIVITIES[breach.domains.ADDED_RECENT])))
    assert one_failed["row"]["status"] == "partial"
    assert "breach.domain_added_recent:activity_read_failed" in one_failed["row"]["limits"]

    # Every stream of both rules failed, or the window never read: not assessed.
    assert _m365_domains(_window(state="partial", failed=tuple(ACTIVITIES)))["row"]["status"] == "not_assessed"
    invalid = _m365_domains(_window(state="not_assessed", reason="invalid_window", streams=[]))
    assert (invalid["row"]["status"], invalid["row"]["reason"]) == ("not_assessed", "invalid_window")
    assert invalid["block"]["audit_span"] is None

    # A window longer than the read covers, and a read cut at its cap, are partial too.
    assert _m365_domains(_window(days=60, retention=None))["row"]["reason"] == "retention_limited:7"
    assert _m365_domains(_window(truncated=True))["row"]["reason"] == "collection_truncated"
    # The security collector finishing partially for another reason does not change a complete audit read.
    assert _m365_domains(_window(), _ledger(*M365_COLLECTORS, security="partial_success"))["row"]["status"] == "clear"
    # A security collector that never ran is not assessed.
    ledger = _ledger(*[c for c in M365_COLLECTORS if c != "security"])
    assert _m365_domains(_window(), ledger)["row"]["reason"] == "collector_not_run"


def test_mail_ca_and_consent_gaps_are_not_assessed_and_an_empty_read_is_clear() -> None:
    ledger = _ledger(*M365_COLLECTORS)
    hidden = {"is_enabled": True, "user_id": "u", "rule_id": "r", "forwards_externally": True, "display_name": "Fwd",
              "hide_from_user_state": "unknown"}
    snapshot = {**M365_SNAPSHOT, "inbox_rule_objects": _section(hidden)}
    rows = _signals(build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger))
    assert rows["m365.mail_forwarding_rule"]["status"] == "partial"
    assert "breach.inbox_rule_forward_and_hide:hide_state_unknown" in rows["m365.mail_forwarding_rule"]["limits"]

    undated = {"kind": "conditional_access_policy", "id": "p", "state": "enabled",
               "grant_controls": {"built_in_controls": ["mfa"]}, "non_break_glass_exclusions": ["user-1"]}
    snapshot = {**M365_SNAPSHOT, "conditional_access_graph": _section(undated), "break_glass_assessment": _section()}
    rows = _signals(build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger))
    assert (rows["m365.ca_exclusion"]["status"], rows["m365.ca_exclusion"]["reason"]) == ("not_assessed", "modified_time_unavailable")

    grant = {"source_name": "oauth2PermissionGrants", "service_principal_id": "s", "scope": "Mail.Send"}
    snapshot = {**M365_SNAPSHOT, "application_consents": _section(grant)}
    rows = _signals(build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger))
    assert (rows["m365.consent_grant"]["status"], rows["m365.consent_grant"]["reason"]) == ("not_assessed", "section_absent")
    assert "breach.unverified_app_high_scope_consent:own_tenant_unknown" in rows["m365.consent_grant"]["limits"]

    # Sections a real run leaves out when empty (no inbox rule, no Conditional Access policy) read clear on a complete ledger.
    bare = {"breach_audit_events": _section(_window()), **TRANSPORT_RULES_READ}
    rows = _signals(build_breach_sweep(provider="m365", findings=[], normalized_snapshot=bare, coverage_ledger=ledger, now=AS_OF))
    assert rows["m365.mail_forwarding_rule"]["status"] == "clear" and rows["m365.ca_exclusion"]["status"] == "clear"


def test_every_catalogue_section_is_mapped_to_a_real_collector() -> None:
    from auditex.google_workspace.collectors import REGISTRY as GOOGLE_REGISTRY  # noqa: PLC0415
    from azure_tenant_audit.collectors import REGISTRY  # noqa: PLC0415

    real = {"m365": set(REGISTRY), "gws": set(GOOGLE_REGISTRY)}
    for provider, mapping in SECTION_COLLECTORS.items():
        assert {name for names in mapping.values() for name in names} <= real[provider]
        for signal in breach.catalogue(provider):
            extra = signal["parameters"].get("section_collectors", {})
            assert set(extra) <= set(signal["required_sections"]), signal["id"]
            assert all(names and set(names) <= real[provider] for names in extra.values()), signal["id"]
            assert set(signal["required_sections"]) <= (mapping.keys() | extra.keys()), signal["id"]


GWS_COLLECTORS = ("google_directory", "google_gmail_settings", "google_breach_events")


def _gws(read_state: dict | list | None, *, scope: str = "user", extra: dict | None = None, now: datetime | None = AS_OF,
         findings: list[dict] | None = None, window: int = 30) -> dict:
    snapshot = {name: _section() for name in ("google_users", "google_role_assignments", "google_oauth_grants",
                                              "google_mailbox_settings")}
    if read_state:
        snapshot["google_breach_events"] = _section(*(read_state if isinstance(read_state, list) else [read_state]))
    snapshot["snapshot"] = {"subject_scope": {"google_gmail_settings": scope}}
    snapshot.update(extra or {})
    block = build_breach_sweep(provider="gws", findings=findings or [], normalized_snapshot=snapshot,
                               coverage_ledger=_ledger(*GWS_COLLECTORS), window_days=window, now=now)
    return {"signals": _signals(block), "block": block}


def _read_state(**overrides: object) -> dict:
    return {"kind": "google_breach_events_read_state", "complete": True, "removal_stream_complete": True,
            "window_start": "2026-06-01T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", **overrides}


def test_a_catalogue_wave_two_signal_uses_gws_audit_and_new_section_coverage(monkeypatch) -> None:
    signal = {
        "id": "gws.test_combined_audit_coverage", "provider": "gws", "wave": 2,
        "rule_ids": ["google.breach_test_combined_audit_coverage"],
        "required_sections": ["google_breach_events", "google_test_audit_section"],
        "parameters": {"section_collectors": {"google_test_audit_section": ["google_breach_events"]}},
    }
    monkeypatch.setattr(breach_report, "catalogue", lambda provider: [signal])
    sid = "gws.test_combined_audit_coverage"
    assert _gws(_read_state())["signals"][sid]["status"] == "clear"
    short = _gws(_read_state(window_start="2026-11-20T00:00:00Z"))["signals"][sid]
    assert (short["status"], short["reason"]) == ("partial", "audit_span_short:9")
    missing = _gws(None)["signals"][sid]
    assert (missing["status"], missing["reason"]) == ("not_assessed", "section_absent")
    hit = _gws(_read_state(), findings=[_finding("google.breach_test_combined_audit_coverage")])["signals"][sid]
    assert (hit["status"], hit["finding_ids"]) == ("found", ["google.breach_test_combined_audit_coverage:x"])


def test_the_google_status_comes_from_the_breach_event_read_state_and_the_subject_scope() -> None:
    ok = _gws(_read_state())
    assert ok["signals"]["gws.dwd_client"]["status"] == "clear" and ok["signals"]["gws.super_admin"]["status"] == "clear"
    assert ok["block"]["audit_span"]["complete"] is True and ok["block"]["audit_span"]["days"] == 181

    cut = _gws(_read_state(complete=False, removal_stream_complete=False))
    row = cut["signals"]["gws.dwd_client"]
    assert (row["status"], row["reason"]) == ("partial", "events_read_incomplete")
    assert "removal_stream_incomplete" in row["limits"]
    # The role and user sections are not the events: oauth is unaffected (its Apps Script part is never checked).
    assert (cut["signals"]["gws.oauth_scope"]["status"], cut["signals"]["gws.oauth_scope"]["reason"]) == (
        "partial", "apps_script_not_assessed")

    # No stream a signal is decided by was read: nothing was judged. The other signal keeps what its streams returned.
    authorise = _gws(_read_state(complete=False, failed_events=["AUTHORIZE_API_CLIENT_ACCESS"]))["signals"]
    assert (authorise["gws.dwd_client"]["status"], authorise["gws.dwd_client"]["reason"]) == ("not_assessed", "activity_read_failed")
    assert authorise["gws.super_admin"]["status"] == "partial"
    one_of_two = _gws(_read_state(complete=False, failed_events=["ASSIGN_ROLE"]))["signals"]
    assert one_of_two["gws.super_admin"]["status"] == "partial"
    # Every stream failed: no signal is judged and no span is claimed as read.
    none = _gws(_read_state(complete=False, removal_stream_complete=False, incomplete_reason="activity_read_failed"))
    assert none["block"]["audit_span"] is None
    assert {none["signals"][name]["reason"] for name in ("gws.dwd_client", "gws.super_admin")} == {"activity_read_failed"}

    short = _gws(_read_state(window_start="2026-11-20T00:00:00Z"))
    assert short["signals"]["gws.dwd_client"]["reason"] == "audit_span_short:9"
    assert _gws(None)["signals"]["gws.dwd_client"]["reason"] == "section_absent"
    unreadable = _gws(_read_state(window_start=None, window_end=None))
    assert unreadable["signals"]["gws.dwd_client"]["reason"] == "window_unreadable"
    # Some users' OAuth grants could not be listed.
    errors = _gws(_read_state(), extra={"google_oauth_grant_errors": _section({"user_key": "u"})})
    assert (errors["signals"]["gws.oauth_scope"]["status"], errors["signals"]["gws.oauth_scope"]["reason"]) == (
        "partial", "oauth_grants_unreadable")
    # Gmail read as the delegated admin is one mailbox, not the domain.
    assert _gws(_read_state(), scope="admin")["signals"]["gws.gmail_forwarding_filter"]["reason"] == "subject_scoped"
    # A mapped hygiene finding is the Gmail answer.
    snapshot = _gws(_read_state())
    hit = build_breach_sweep(
        provider="gws", findings=[_finding("google.gmail_hidden_forwarding_filter")], normalized_snapshot={
            **{n: _section() for n in ("google_users", "google_role_assignments", "google_oauth_grants", "google_mailbox_settings")},
            "google_breach_events": _section(_read_state()), "snapshot": {"subject_scope": {"google_gmail_settings": "user"}}},
        coverage_ledger=_ledger(*GWS_COLLECTORS),
    )
    assert snapshot and _signals(hit)["gws.gmail_forwarding_filter"]["status"] == "found"


def test_the_pack_block_validates_renders_and_an_older_pack_without_it_still_does(tmp_path: Path) -> None:
    validator = jsonschema.Draft202012Validator(SCHEMA)
    assert engine_cli.main(["--offline", "--sample", str(M365_SAMPLE), "--tenant-name", "t", "--run-name", "m",
                            "--out", str(tmp_path), "--as-of", "2026-11-01", "--breach-window-days", "14"]) == 0
    run = tmp_path / "t-m"
    pack = json.loads((run / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    block = pack["breach_sweep"]
    validator.validate(pack)
    assert block["window_days"] == 14 and sum(block["counts"].values()) == len(breach.catalogue("m365"))
    markdown = Path(render_report(run_dir=str(run), format_name="md", profile="local")["output_path"]).read_text("utf-8")
    assert "## Breach sweep" in markdown and "Partial and not assessed are not clear." in markdown
    html = Path(render_report(run_dir=str(run), format_name="html", profile="local")["output_path"]).read_text("utf-8")
    assert "Breach Sweep" in html
    # The MCP summary lifts the block out of the report pack, so it survives the pack being dropped.
    assert summarize_run_raw(str(run))["breach_sweep"] == block
    # An older bundle has no block: the pack, and the report built from it, are valid as they were.
    older = {key: value for key, value in pack.items() if key != "breach_sweep"}
    validator.validate(older)
    (run / "reports" / "report-pack.json").write_text(json.dumps(older), encoding="utf-8")
    assert "Breach sweep" not in Path(
        render_report(run_dir=str(run), format_name="md", profile="local", output_path=str(tmp_path / "o.md"))["output_path"]
    ).read_text("utf-8")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({**pack, "breach_sweep": {**block, "unknown": 1}})


def test_a_google_workspace_run_carries_the_block(tmp_path: Path) -> None:
    code = product_cli.main(["google", "run", "--offline", "--sample", str(GOOGLE_SAMPLE), "--tenant-name", "g",
                             "--run-name", "w", "--out", str(tmp_path)])
    assert code in (0, 1)
    pack = json.loads((tmp_path / "g-w" / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(SCHEMA).validate(pack)
    assert {row["id"] for row in pack["breach_sweep"]["signals"]} == {s["id"] for s in breach.catalogue("gws")}


def test_the_capped_mcp_summary_keeps_a_small_breach_block() -> None:
    row = {"id": "m365.app_credential", "status": "found", "reason": None, "finding_count": 400,
           "finding_ids": [f"f{i}" for i in range(10)], "supporting_finding_ids": [], "limits": []}
    result = {
        "manifest": {"run_id": "r"},
        "report_pack": {"findings": ["x" * 100] * 2000},
        "findings": ["y" * 100] * 2000,
        "breach_sweep": {"window_days": 30, "audit_span": None, "counts": {"found": 1}, "signals": [row] * 11},
    }
    capped = _cap_summary(result)
    assert len(json.dumps(capped)) <= SUMMARY_RESPONSE_BUDGET_BYTES
    assert capped["breach_sweep"]["signals"][0]["id"] == "m365.app_credential"
    assert "report_pack" in capped["omitted_sections"]


def test_breach_markdown_shows_deciding_counts_and_labels_listed_support() -> None:
    rows = [
        {"id": "mixed", "status": "found", "finding_count": 2, "finding_ids": ["a", "b"],
         "supporting_finding_ids": ["c"]},
        {"id": "capped", "status": "found", "finding_count": 42, "finding_ids": [f"d{i}" for i in range(10)],
         "supporting_finding_ids": [f"s{i}" for i in range(10)], "accepted_finding_count": 3},
        {"id": "scoped", "status": "not_assessed", "reason": "subject_scoped", "finding_count": 0,
         "supporting_finding_ids": ["single-mailbox"]},
    ]
    block = {"window_days": 30, "signals": rows}
    before = json.dumps(block)

    lines = breach_report.render_markdown_lines(block, inline=str)

    assert [line for line in lines if line.startswith("- ")] == [
        "- mixed: found (2 finding(s), 1 supporting finding(s) listed)",
        "- capped: found (42 finding(s), 10 supporting finding(s) listed); 3 waived finding(s)",
        "- scoped: not_assessed (subject_scoped, 1 supporting finding(s) listed)",
    ]
    assert json.dumps(block) == before


def test_an_open_external_forwarding_finding_means_the_mail_signal_is_never_clear() -> None:
    def mail(*findings: dict) -> dict:
        block = build_breach_sweep(provider="m365", findings=list(findings), normalized_snapshot=M365_SNAPSHOT,
                                   coverage_ledger=_ledger(*M365_COLLECTORS))
        return _signals(block)["m365.mail_forwarding_rule"]

    assert mail()["status"] == "clear"
    # An inbox rule that only forwards outside answers the signal too: its title promises external forwarding.
    for rule in ("exchange.mailbox_forwarding_configured", "exchange.transport_external_redirect",
                 "mailbox_forwarding.external_inbox_rule"):
        row = mail(_finding(rule))
        assert (row["status"], row["finding_ids"], row["supporting_finding_ids"]) == ("found", [f"{rule}:x"], [])
        waived = mail(_finding(rule, "accepted_risk"))
        assert (waived["status"], waived["accepted_finding_count"]) == ("clear", 1)
    # A rule that only hides mail stays supporting evidence: the breach inbox rules decide those.
    row = mail(_finding("mailbox_forwarding.hide_from_user"))
    assert (row["status"], row["supporting_finding_ids"]) == ("clear", ["mailbox_forwarding.hide_from_user:x"])
    # The Exchange forwarding read is required: without the Exchange collector the signal is not assessed.
    block = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=M365_SNAPSHOT,
                               coverage_ledger=_ledger(*(c for c in M365_COLLECTORS if c != "exchange_policy")))
    assert _signals(block)["m365.mail_forwarding_rule"]["reason"] == "collector_not_run"


def test_the_oauth_signal_never_reads_clear_because_apps_script_projects_are_not_checked() -> None:
    row = _gws(_read_state())["signals"]["gws.oauth_scope"]
    assert (row["status"], row["reason"]) == ("partial", "apps_script_not_assessed")
    assert "apps_script_not_assessed" in row["limits"]
    found = _gws(_read_state(), findings=[_finding("google.breach_unverified_app_broad_scope")])["signals"]["gws.oauth_scope"]
    assert found["status"] == "found" and "apps_script_not_assessed" in found["limits"]


def test_a_hit_from_the_one_signed_in_mailbox_is_supporting_and_the_signal_stays_not_assessed() -> None:
    hit = [_finding("google.gmail_hidden_forwarding_filter")]
    row = _gws(_read_state(), scope="admin", findings=hit)["signals"]["gws.gmail_forwarding_filter"]
    assert (row["status"], row["reason"], row["finding_count"], row["finding_ids"]) == (
        "not_assessed", "subject_scoped", 0, [])
    assert row["supporting_finding_ids"] == ["google.gmail_hidden_forwarding_filter:x"]
    # Read domain-wide, the same hit answers the signal.
    assert _gws(_read_state(), findings=hit)["signals"]["gws.gmail_forwarding_filter"]["status"] == "found"


def test_replayed_google_bounds_are_compared_exactly_and_only_a_live_read_keeps_its_gap() -> None:
    early = _gws(_read_state(window_end="2026-11-28T23:01:00Z"))["signals"]["gws.dwd_client"]
    assert (early["status"], early["reason"]) == ("partial", "audit_span_short:29")
    late_start = _gws(_read_state(window_start="2026-06-01T00:59:00Z"), window=181)["signals"]["gws.dwd_client"]
    assert (late_start["status"], late_start["reason"]) == ("partial", "audit_span_short:180")
    assert _gws(_read_state(), window=181)["signals"]["gws.dwd_client"]["status"] == "clear"
    # A live run (no pinned as-of) allows the gap between the end of its read and the block being built.
    live_end = (datetime.now(UTC) - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    live = _gws(_read_state(window_end=live_end), now=None)["signals"]["gws.dwd_client"]
    assert live["status"] == "clear"


@pytest.mark.parametrize(
    "state",
    [
        _read_state(complete="true"),
        _read_state(removal_stream_complete=1),
        _read_state(complete=False, incomplete_reason="malformed_section"),
        [_read_state(complete=False), _read_state()],
    ],
)
def test_a_google_read_state_not_exactly_as_written_is_not_assessed_malformed(state) -> None:
    row = _gws(state)["signals"]["gws.dwd_client"]
    assert (row["status"], row["reason"]) == ("not_assessed", "malformed_section")


ATTACK = "x](https://evil.example)\n# pwned <img src=x onerror=alert(1)> | cell \u202e\\"


def test_every_breach_field_reaches_markdown_and_html_through_the_shared_escaping(tmp_path: Path) -> None:
    assert engine_cli.main(["--offline", "--sample", str(M365_SAMPLE), "--tenant-name", "t", "--run-name", "m",
                            "--out", str(tmp_path), "--as-of", "2026-11-01"]) == 0
    run = tmp_path / "t-m"
    path = run / "reports" / "report-pack.json"
    pack = json.loads(path.read_text(encoding="utf-8"))
    row = {"id": ATTACK, "provider": "m365", "title": ATTACK, "wave": 1, "status": "found", "reason": ATTACK,
           "finding_count": 1, "finding_ids": [ATTACK], "supporting_finding_ids": [ATTACK], "limits": [ATTACK],
           "context_rows": [{"json_pointer": "/cross_tenant_partner_objects/records/0", "message": ATTACK}]}
    pack["breach_sweep"] = {
        "window_days": 30, "counts": {"found": 1, "clear": 0, "partial": 0, "not_assessed": 0}, "signals": [row],
        "audit_span": {"window_start": ATTACK, "window_end": ATTACK, "days": 1, "complete": False},
    }
    jsonschema.Draft202012Validator(SCHEMA).validate(pack)
    path.write_text(json.dumps(pack), encoding="utf-8")
    markdown = Path(render_report(run_dir=str(run), format_name="md", profile="local",
                                  output_path=str(tmp_path / "r.md"))["output_path"]).read_text("utf-8")
    section = markdown.split("## Breach sweep", 1)[1].split("\n## ", 1)[0]
    assert "x\\](https://evil.example)" in section and "x](https" not in section
    assert "<img" not in section and "\n# pwned" not in section and not re.search(r"(?<!\\)\|", section)
    assert "\u202e" not in section
    html = Path(render_report(run_dir=str(run), format_name="html", profile="local",
                              output_path=str(tmp_path / "r.html"))["output_path"]).read_text("utf-8")
    assert "<img src=x" not in html and "\u202e" not in html


def test_a_schema_valid_oversized_breach_block_still_fits_the_capped_mcp_summary() -> None:
    long = "\u0000\u202e" * 1000
    row = {"id": long, "provider": "gws", "title": long, "wave": 1, "status": "partial", "reason": long,
           "finding_count": 10**12, "finding_ids": [long], "supporting_finding_ids": [long], "limits": [long]}
    huge = {"window_days": 10**4000, "audit_span": None,
            "counts": {"found": 10**4000, "clear": 0, "partial": 500, "not_assessed": 0}, "signals": [row] * 500}
    jsonschema.Draft202012Validator(SCHEMA["properties"]["breach_sweep"]).validate(huge)
    for result in ({"manifest": {"run_id": "r"}, "breach_sweep": huge},
                   {"manifest": {"run_id": "r"}, "findings": ["y" * 100] * 2000, "breach_sweep": huge}):
        capped = _cap_summary(result)
        assert len(json.dumps(capped)) <= SUMMARY_RESPONSE_BUDGET_BYTES
        sweep = capped["breach_sweep"]
        assert len(sweep["signals"]) == 16 and sweep["skipped"] == 484
        assert sweep["window_days"] is None and sweep["signals"][0]["status"] == "partial"
        assert capped["manifest"]["run_id"] == "r"
