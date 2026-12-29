"""Internal run-proof fields never change literal ScubaGear export inputs."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from test_scubagear_export import PROVIDER

from auditex.rule_assessment import policy_catalogue
from auditex.scubagear_export import load_export, project_export
from azure_tenant_audit.value_rules.defender_targeted_users import (
    BINDING_KEY,
    COVERAGE_KEY,
    validate_coverage_shape,
)

_FIXTURES = json.loads((Path(__file__).parent / "fixtures/targeted-users-coverage-v1.json").read_text())
_KNOWN = next(case["policy_row"][COVERAGE_KEY] for case in _FIXTURES["cases"] if case["case"] == "met_path")


@pytest.mark.parametrize("state", ["known", "unusable", "not_collected"])
def test_provider_literal_rows_ignore_run_only_summary_fields(tmp_path, state):
    raw = json.loads(PROVIDER.read_text())
    raw["anti_phish_policies"] = [{
        "Identity": "literal-policy",
        "EnableTargetedUserProtection": True,
        "TargetedUsersToProtect": ["Literal Person;literal@example.test", "Other;other@example.test"],
    }]
    raw["securitysuite_successful_commands"] = ["Get-AntiPhishPolicy"]
    raw["securitysuite_unsuccessful_commands"] = []
    baseline = deepcopy(raw["anti_phish_policies"])
    for row in raw["anti_phish_policies"]:
        coverage = dict(_KNOWN) if state == "known" else {"version": 1, "state": state}
        assert validate_coverage_shape(coverage)
        row[COVERAGE_KEY] = coverage
        row[BINDING_KEY] = {field: _KNOWN[field] for field in ("input_count", "input_hmac_sha256")}
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(raw))
    before = path.read_bytes()
    loaded = load_export(path)
    original_rows = deepcopy(loaded.raw["anti_phish_policies"])
    projection, _ = project_export(loaded, policy_catalogue()["policies"])
    assert projection.rule_sections["anti_phish_policies"] == baseline
    assert loaded.raw["anti_phish_policies"] == original_rows
    assert path.read_bytes() == before
