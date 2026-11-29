"""Breach sweep report block (B6): found, clear and not assessed per signal, the schema, the renderers, the MCP cap."""
from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

from auditex import cli as product_cli
from auditex.mcp_server import (
    SUMMARY_RESPONSE_BUDGET_BYTES,
    _cap_summary,
    summarize_run_raw,
)
from auditex.reporting import render_report
from azure_tenant_audit import breach
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.breach.report import build_breach_sweep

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
M365_SNAPSHOT = {
    name: _section()
    for name in ("application_consents", "application_credential_objects", "service_principal_credential_objects",
                 "service_principals", "role_assignments", "inbox_rule_objects", "mailbox_setting_objects",
                 "exchange_policy_objects", "domain_hybrid_objects", "policies")
}


def _signals(block: dict) -> dict[str, dict]:
    return {row["id"]: row for row in block["signals"]}


def _finding(rule_id: str, status: str = "open") -> dict:
    return {"id": f"{rule_id}:x", "rule_id": rule_id, "status": status}


def test_every_signal_reads_found_clear_or_not_assessed_and_a_waiver_clears_it() -> None:
    kwargs = {"provider": "m365", "normalized_snapshot": M365_SNAPSHOT, "coverage_ledger": _ledger(*M365_COLLECTORS)}
    clear = build_breach_sweep(findings=[], **kwargs)
    assert {row["id"] for row in clear["signals"]} == {s["id"] for s in breach.catalogue("m365")}
    states = _signals(clear)
    assert states["m365.app_credential"]["status"] == "clear"
    # No audit read in this snapshot, so the audit-backed signal is never clear; wave 2 is planned, not clear.
    assert states["m365.domain_federation"]["reason"] == "section_absent"
    assert states["m365.partner_relationship"]["reason"] == "wave_2_planned"
    assert clear["counts"] == {"found": 0, "clear": 4, "not_assessed": 3}

    found = build_breach_sweep(findings=[_finding("breach.sp_credential_added")], **kwargs)
    row = _signals(found)["m365.app_credential"]
    assert (row["status"], row["finding_ids"], row["finding_count"]) == ("found", ["breach.sp_credential_added:x"], 1)

    waived = build_breach_sweep(findings=[_finding("breach.sp_credential_added", "accepted_risk")], **kwargs)
    assert _signals(waived)["m365.app_credential"]["status"] == "clear"


def test_missing_or_incomplete_evidence_is_never_clear() -> None:
    def state(ledger: list[dict], snapshot: dict = M365_SNAPSHOT) -> dict:
        block = build_breach_sweep(
            provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger
        )
        return _signals(block)["m365.consent_grant"]

    base = [c for c in M365_COLLECTORS if c != "app_consent"]
    assert state(_ledger(*base))["reason"] == "collector_not_run"
    assert state(_ledger(*M365_COLLECTORS, app_consent="blocked_permission"))["reason"] == "collector_blocked:app_consent"
    partial = state(_ledger(*M365_COLLECTORS, app_consent="partial_success"))
    assert (partial["status"], partial["reason"]) == ("not_assessed", "collector_partial:app_consent")
    assert state(_ledger(*M365_COLLECTORS), {k: v for k, v in M365_SNAPSHOT.items() if k != "service_principals"})[
        "reason"] == "section_absent"
    # A partial read that still found something is a found, and the gap stays listed.
    block = build_breach_sweep(
        provider="m365", findings=[_finding("breach.unverified_app_high_scope_consent")], normalized_snapshot=M365_SNAPSHOT,
        coverage_ledger=_ledger(*M365_COLLECTORS, app_consent="partial_success"),
    )
    row = _signals(block)["m365.consent_grant"]
    assert row["status"] == "found" and "collector_partial:app_consent" in row["limits"]
    # A run that never looked at any breach evidence carries no block.
    assert build_breach_sweep(provider="m365", findings=[], normalized_snapshot={}, coverage_ledger=_ledger("teams")) is None


def test_a_short_audit_span_and_a_subject_scoped_mailbox_are_not_assessed() -> None:
    audit = lambda start, end, complete=True: _section(  # noqa: E731
        {"kind": "breach_audit_events_read_state", "window_start": start, "window_end": end, "complete": complete}
    )
    snapshot = {**M365_SNAPSHOT, "breach_audit_events": audit("2026-11-22T00:00:00Z", "2026-11-29T00:00:00Z")}
    ledger = _ledger(*M365_COLLECTORS)
    short = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger)
    assert short["audit_span"]["days"] == 7
    assert _signals(short)["m365.domain_federation"]["reason"] == "audit_span_short:7"
    full = {**M365_SNAPSHOT, "breach_audit_events": audit("2026-10-29T00:00:00Z", "2026-11-29T00:00:00Z")}
    ok = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=full, coverage_ledger=ledger)
    assert _signals(ok)["m365.domain_federation"]["status"] == "clear"

    gws = {name: _section() for name in ("google_users", "google_role_assignments", "google_oauth_grants",
                                         "google_mailbox_settings", "google_breach_events")}
    gws["snapshot"] = {"subject_scope": {"google_gmail_settings": "admin"}}
    block = build_breach_sweep(
        provider="gws", findings=[], normalized_snapshot=gws,
        coverage_ledger=_ledger("google_directory", "google_gmail_settings", "google_breach_events"),
    )
    assert _signals(block)["gws.gmail_forwarding_filter"]["reason"] == "subject_scoped"
    # Gmail has no wave 1 rule of its own: a mapped hygiene finding is the answer there.
    gws["snapshot"] = {"subject_scope": {"google_gmail_settings": "user"}}
    hit = build_breach_sweep(
        provider="gws", findings=[_finding("google.gmail_hidden_forwarding_filter")], normalized_snapshot=gws,
        coverage_ledger=_ledger("google_directory", "google_gmail_settings", "google_breach_events"),
    )
    assert _signals(hit)["gws.gmail_forwarding_filter"]["status"] == "found"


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
    assert "## Breach sweep" in markdown and "Not assessed is not clear." in markdown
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
