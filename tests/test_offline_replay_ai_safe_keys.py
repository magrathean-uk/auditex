"""M18-T03c: an offline sample whose names would make the bundle fail its own AI-safe check never does.

The offline_replay fuzz target replayed samples whose section names or ``_fixture_provenance`` carried keys the AI-safe
scan flags (``*_credentials_dup``, ``applicationCredentials``); the bundle then failed its own validation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from azure_tenant_audit.cli import run_offline


def _replay(tmp_path: Path, sample: dict[str, Any]) -> Path:
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    assert run_offline(sample_path, tmp_path / "out", "contoso", "r") in (0, 1)
    return tmp_path / "out" / "contoso-r"


def _validation(run_dir: Path) -> dict[str, Any]:
    return json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))


def test_a_section_name_the_ai_safe_scan_flags_is_not_counted(tmp_path: Path) -> None:
    sample = {
        "app_credentials": {
            "servicePrincipalCredentials": {"value": [{"id": "sp-1"}]},
            "servicePrincipalCredentials_dup": {"value": [{"id": "sp-1"}], "item_count": 1},
            "clientSecretRotation": {"value": [{"id": "sp-1"}]},
        }
    }

    run_dir = _replay(tmp_path, sample)

    validation = _validation(run_dir)
    assert validation["valid"] is True, validation["issues"]
    counts = json.loads((run_dir / "ai_safe" / "run_summary.json").read_text(encoding="utf-8"))["sample_counts"]
    assert counts.get("service_principal_credentials") == 1
    assert "service_principal_credentials_dup" not in counts and "client_secret_rotation" not in counts


def test_fixture_provenance_keeps_no_key_or_value_the_ai_safe_scan_rejects(tmp_path: Path) -> None:
    sample = {
        "_fixture_provenance": {
            "fixture_id": "synth-m365-t00001",
            "provider": {"applicationCredentials": {"value": [{"id": "app-1"}]}, "name": "m365"},
            "note": "Bearer abc.def",
            "client_secret": "s",
            "bootstrap_seed": {"run_dir": "/srv/lab/run-1", "password": "p"},
        },
        "identity": {"users": {"value": []}},
    }

    run_dir = _replay(tmp_path, sample)

    validation = _validation(run_dir)
    assert validation["valid"] is True, validation["issues"]
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert manifest["fixture_provenance"] == {
        "fixture_id": "synth-m365-t00001", "provider": {"name": "m365"}, "bootstrap_seed": {"run_dir": "run-1"},
    }


def test_fixture_provenance_for_bundle_drops_rejected_names_and_values_at_any_depth() -> None:
    from azure_tenant_audit.offline_replay import fixture_provenance_for_bundle

    assert fixture_provenance_for_bundle(
        {"fixture_id": "f", "rows": [{"secret": 1, "id": "a"}, "eyJhbGciOi.eyJzdWIi.sig"], "seed_kind": "known_bad"}
    ) == {"fixture_id": "f", "rows": [{"id": "a"}], "seed_kind": "known_bad"}
    assert fixture_provenance_for_bundle(None) is None


def test_a_read_of_one_object_is_counted_by_its_kind_and_never_named(tmp_path: Path) -> None:
    """F-447: a coverage row of one mailbox, group or domain carries its identifier in its name. The AI-safe summary says
    that it holds no personal data, and the customer pack copies the same counts, so only the kind of read is a key."""
    from azure_tenant_audit.normalize import (
        build_ai_safe_summary,
        build_normalized_snapshot,
    )

    users = ["0d3e1a7f-0000-4000-8000-000100000001", "ann.smith@contoso.example"]
    rows = [{"collector": "mailbox_forwarding", "name": f"{kind}:{user}", "item_count": 2, "status": "ok"}
            for kind in ("messageRules", "mailboxSettings") for user in users]
    rows += [{"collector": "dns_posture", "name": f"posture:{domain}", "item_count": 1, "status": "ok"}
             for domain in ("contoso.example", "smith-family.example")]
    rows += [{"collector": "identity", "name": "users", "item_count": 7, "status": "ok"}]

    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads={}, coverage_rows=rows)
    counts = build_ai_safe_summary(snapshot, findings=[])["full_counts"]

    assert counts == {"message_rules": 4, "mailbox_settings": 4, "posture": 2, "users": 7}


def test_the_lists_of_cut_reads_name_no_case(tmp_path: Path) -> None:
    from azure_tenant_audit.normalize import build_ai_safe_summary

    case = "5b9ec0de-7777-4000-8000-00000000c0de"
    snapshot = {"snapshot": {"collection_limited_sections": [f"ediscovery.case_{case}.searches", "ediscovery.case_other.searches", "identity.users"],
                             "normalization_incomplete_sections": [f"ediscovery.case_{case}.operations"],
                             "truncated_sections": ["messageRules:ann@contoso.example", "users"]}}
    summary = build_ai_safe_summary(snapshot, findings=[])

    assert summary["collection_limited_sections"] == ["ediscovery.case.searches", "identity.users"]
    assert summary["normalization_incomplete_sections"] == ["ediscovery.case.operations"]
    assert summary["truncated_sections"] == ["messageRules", "users"]


def test_the_ai_context_entry_warns_that_it_can_hold_personal_data(tmp_path: Path) -> None:
    from auditex import mcp_server, report_handoff, report_pack

    run_dir = _replay(tmp_path, {"app_credentials": {"servicePrincipalCredentials": {"value": [{"id": "sp-1"}]}}})
    name = "ai_context.json"
    warning = "It can hold tenant identifiers and personal data."
    summary = mcp_server.summarize_run_raw(str(run_dir))
    [citation] = [row for row in summary["citations"] if row["artifact_path"] == name]
    assert citation["reason"] == f"Context and artifact index for AI tools. {warning}"

    handoff = report_handoff.enterprise_handoff(run_dir)
    [artifact] = [row for row in handoff["artifacts"] if row["path"] == name]
    [pack_purpose] = [purpose for path, purpose in report_pack._CUSTOMER_SAFE_SOURCE_ARTIFACTS if path == name]
    assert artifact["present"] is True
    assert artifact["purpose"] == pack_purpose == f"Bundle context and artifact index for AI tools. {warning}"


def test_the_product_manual_does_not_label_the_ai_context_as_safe() -> None:
    root = Path(__file__).resolve().parents[1]
    assert "ai-safe context" not in (root / "docs" / "guides" / "product-manual.md").read_text(encoding="utf-8").casefold()
