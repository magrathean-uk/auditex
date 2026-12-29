"""M18-T03c: a Microsoft 365 replay whose bundle fails its own contract validation never exits 0.

A sample mixing two tenants' evidence is refused by validation (tenant_identity_conflict); the replay exited 0 as if
the audit had succeeded, while the Google Workspace replay already exits 1 for an invalid bundle.
"""

from __future__ import annotations

import json
from pathlib import Path

from azure_tenant_audit.cli import run_offline

TENANT_A = "34071e69-ca7b-4c84-af57-cdc612655472"
TENANT_B = "d7909c78-e2d5-44db-9b70-f6149dc5dbdd"


def _replay(tmp_path: Path, sample: dict) -> tuple[int, dict]:
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    code = run_offline(sample_path, tmp_path / "out", "contoso", "r")
    return code, json.loads((tmp_path / "out" / "contoso-r" / "validation.json").read_text(encoding="utf-8"))


def test_a_replay_whose_bundle_fails_validation_exits_1(tmp_path: Path) -> None:
    sample = {
        "identity": {"organization": {"value": [{"id": TENANT_A, "displayName": "Contoso"}]}},
        "domains_hybrid": {"organization": {"value": [{"id": TENANT_B}]}},
    }

    code, validation = _replay(tmp_path, sample)

    assert validation["valid"] is False
    assert [issue["code"] for issue in validation["issues"]] == ["tenant_identity_conflict"]
    assert code == 1


def test_a_clean_replay_still_exits_0(tmp_path: Path) -> None:
    sample = {
        "identity": {"organization": {"value": [{"id": TENANT_A, "displayName": "Contoso"}]}},
        "domains_hybrid": {"organization": {"value": [{"id": TENANT_A}]}},
    }

    code, validation = _replay(tmp_path, sample)

    assert validation["valid"] is True, validation["issues"]
    assert code == 0


def test_partial_workload_notice_does_not_claim_success_when_validation_fails(tmp_path: Path, capsys) -> None:
    from auditex.command_runner import _run_outcome

    sample = {
        "identity": {"organization": {"value": [{"id": TENANT_A}]}},
        "domains_hybrid": {"organization": {"value": [{"id": TENANT_B}]}},
        "dns_posture": {"spf_records": {"value": [], "error": "unavailable", "error_class": "dns_resolver_error"}},
    }

    code, validation = _replay(tmp_path, sample)

    assert code == 1
    assert validation["valid"] is False
    root = tmp_path / "out" / "contoso-r"
    notice = "Partial: dns_posture did not finish. See diagnostics."
    assert notice in capsys.readouterr().err
    assert json.loads((root / "summary.json").read_text(encoding="utf-8"))["partial_workload_notice"] == notice
    assert notice in (root / "summary.md").read_text(encoding="utf-8")
    assert _run_outcome(str(root))["partial_workload_notice"] == notice
