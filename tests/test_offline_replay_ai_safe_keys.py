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
