"""Internal run-proof fields never change literal ScubaGear export inputs."""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from test_scubagear_export import PROVIDER

from auditex.rule_assessment import policy_catalogue
from auditex.scubagear_export import load_export, project_export
from azure_tenant_audit.value_rules.defender_targeted_users import (
    SensitiveUsersBinding,
    bound_coverage,
)

FIXTURES = json.loads(Path("tests/fixtures/targeted-users-coverage-v1.json").read_text())
MET_PATH = next(case for case in FIXTURES["cases"] if case["case"] == "met_path")["policy_row"]["TargetedUsersCoverage"]
BINDING = FIXTURES["harness"]["scuba_config"]["SecuritySuite"]["MS.SECURITYSUITE.2.1v1"]["TargetedUsersCoverageBinding"]


@pytest.mark.parametrize("state", ["known", "unusable", "not_collected"])
def test_provider_literal_rows_ignore_run_only_summary_fields(tmp_path, state):
    raw = json.loads(PROVIDER.read_text())
    raw["anti_phish_policies"] = [{
        "Identity": "literal-policy",
        "EnableTargetedUserProtection": True,
        "TargetedUsersToProtect": ["Bob;bob@example.invalid", "Alice;alice@example.invalid"],
    }]
    raw["securitysuite_successful_commands"] = ["Get-AntiPhishPolicy"]
    raw["securitysuite_unsuccessful_commands"] = []
    baseline = deepcopy(raw["anti_phish_policies"])
    coverage = MET_PATH if state == "known" else {"version": 1, "state": state}
    for row in raw["anti_phish_policies"]:
        row["TargetedUsersCoverage"] = coverage
        row["TargetedUsersCoverageBinding"] = BINDING
        # The run path would accept this summary, so the export path ignores it by choice, not because it is malformed.
        assert bound_coverage(row, SensitiveUsersBinding(**BINDING)) == coverage
    path = tmp_path / "provider.json"
    path.write_text(json.dumps(raw))
    before = path.read_bytes()
    loaded = load_export(path)
    loaded_rows = deepcopy(loaded.raw["anti_phish_policies"])
    assert loaded_rows == raw["anti_phish_policies"]
    projection, _ = project_export(loaded, policy_catalogue()["policies"])
    assert projection.rule_sections["anti_phish_policies"] == baseline
    assert loaded.raw["anti_phish_policies"] == loaded_rows
    assert path.read_bytes() == before
