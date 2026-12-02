"""The internal read contract leaves the existing projection format intact."""
import json
from pathlib import Path

from auditex.rule_assessment import policy_catalogue
from auditex.scubagear_export import load_export, project_export
from azure_tenant_audit.collection_markers import NOT_COLLECTED, EvidenceRead


def test_failed_sharing_read_with_a_present_value_is_not_evidence(tmp_path: Path) -> None:
    source = Path(__file__).parent / "fixtures/scubagear-export/mocktenant-provider-export.json"
    raw = json.loads(source.read_text())
    raw["sharing_policy"] = [{"Name": "Default", "Domains": ["*:ContactsSharing"]}]
    raw["exo_unsuccessful_commands"] = ["Get-SharingPolicy"]
    path = tmp_path / "export.json"
    path.write_text(json.dumps(raw))
    projection, _ = project_export(load_export(path), policy_catalogue()["policies"])
    assert projection.rule_sections["sharing_policy"] == {"collection_status": "not_collected"}
    assert projection.report["sections"]["sharing_policy"]["reason"] == "collector_error"
    assert NOT_COLLECTED == {"collection_status": "not_collected"}
    read = EvidenceRead(state="denied", scope="sharing_policy", observed_at=None)
    assert (read.state, read.scope, read.observed_at) == ("denied", "sharing_policy", None)


def test_before_change_read_has_no_implied_timestamp_or_completeness(tmp_path: Path) -> None:
    from test_gws_scuba_projection import (
        ENROLLED,
        GROUPS_ON,
        _policy,
        load,
        replay,
        verdict,
        write,
    )

    from auditex.google_workspace.normalize import _policy_settings_read
    from auditex.google_workspace.scuba_projection import project_gws_run

    first = _policy("groups_for_business.groups_sharing", {"ownersCanAllowExternalMembers": True})
    other = _policy("groups_for_business.groups_sharing", {"collaborationCapability": "DOMAIN_USERS_ONLY"})
    other["name"] += "-2"
    run = replay(tmp_path, [ENROLLED, GROUPS_ON, _policy("gmail.service_status", {"serviceState": "ENABLED"}),
                            _policy("gmail.auto_forwarding", {"enableAutoForwarding": False}), first, other])
    units = load(run, "normalized/google_org_units.json")["records"]
    earlier, _ = _policy_settings_read(
        load(run, "raw/google_policies.json"), [{"name": "google_policies", "status": "ok"}], [],
        {row["id"] for row in units if row.get("kind") == "google_org_unit"},
        {row["id"] for row in units if row.get("is_root") is True}, merge_ties=False)
    saved = load(run, "normalized/google_policy_settings.json")
    write(run, "normalized/google_policy_settings.json", {**saved, "records": earlier})
    projection = project_gws_run(run)
    assert verdict(projection, "GWS.GMAIL.11.1v1") == ("met", "no_unit_violates")
    assert verdict(projection, "GWS.GROUPS.1.2v1") == ("not_assessed", "data_unusable_setting_value")
    read = EvidenceRead(state="before_change", scope="gmail_auto_forwarding", observed_at=None)
    assert (read.state, read.scope, read.observed_at) == ("before_change", "gmail_auto_forwarding", None)
