"""Verify findings carry compliance-framework mappings end-to-end."""
from __future__ import annotations

from datetime import UTC

from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot


def _findings_for_dns_missing_dmarc() -> list[dict[str, object]]:
    payloads = {
        "dns_posture": {
            "domains": {"value": []},
            "domainPosture": {
                "value": [
                    {
                        "domain": "contoso.com",
                        "managed_by_microsoft": False,
                        "spf": {"present": True, "all_qualifier": "-"},
                        "dmarc": {"present": False},
                        "dkim": {"selectors_present": ["selector1", "selector2"], "selectors_missing": []},
                        "mta_sts": {"dns_present": True},
                        "bimi": {"present": False},
                    }
                ]
            },
        }
    }
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="run-1", collector_payloads=payloads
    )
    return build_findings([], normalized_snapshot=snapshot)


def test_dns_findings_include_cis_m365_and_mitre_attack_mappings() -> None:
    findings = _findings_for_dns_missing_dmarc()
    finding = next(f for f in findings if f["id"] == "dns_posture:contoso.com:dmarc_missing")
    mappings = finding["framework_mappings"]
    assert "2.1.10" in mappings["cis_m365_v7"]
    assert {"MS.EXO.4.1v1", "MS.EXO.4.2v1", "MS.EXO.4.4v1"} <= set(mappings["cisa_scuba"])
    assert "cis_m365_v3" not in mappings
    assert {"T1566", "T1566.002"} <= set(mappings["mitre_attack"])


def test_external_inbox_rule_has_t1114_attack_mapping() -> None:
    payloads = {
        "mailbox_forwarding": {
            "messageRules": {
                "value": [
                    {
                        "rule_id": "rule-1",
                        "user_id": "u1",
                        "user_principal_name": "alice@contoso.com",
                        "display_name": "External",
                        "is_enabled": True,
                        "forwards_externally": True,
                        "forwards_internally": False,
                        "external_recipients": ["attacker@evil.example"],
                        "internal_recipients": [],
                        "hide_from_user": False,
                        "delete_action": False,
                    }
                ]
            },
            "mailboxSettings": {"value": []},
        }
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)
    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next(f for f in findings if f["id"] == "mailbox_forwarding:u1:rule-1:external_forward")
    mappings = finding["framework_mappings"]
    assert "T1114.003" in mappings.get("mitre_attack", [])
    assert {"AC-4", "AC-20", "AU-12", "IR-4"} <= set(mappings["nist_800_53"])


def test_app_credential_secret_expired_has_iso_27001_mapping() -> None:
    from datetime import datetime, timedelta

    expired_iso = (datetime.now(tz=UTC) - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payloads = {
        "app_credentials": {
            "applicationCredentials": {
                "value": [
                    {
                        "id": "app-1",
                        "display_name": "Expired",
                        "app_id": "1",
                        "sign_in_audience": "AzureADMyOrg",
                        "password_credentials": [{"key_id": "k1", "end_date_time": expired_iso}],
                        "key_credentials": [],
                        "redirect_uris": [],
                        "owner_count": 1,
                        "federated_credentials": [],
                    }
                ]
            },
            "servicePrincipalCredentials": {"value": []},
        }
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)
    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next(f for f in findings if f["id"] == "app_credentials:app-1:secret_expired")
    mappings = finding["framework_mappings"]
    assert {"A.5.16", "A.5.17", "A.8.5"} <= set(mappings["iso_27001"])
    assert {"Article 21(2)(d)", "Article 21(2)(h)"} <= set(mappings["nis2"])


def test_cross_tenant_partner_no_mfa_has_t1199_attack_mapping() -> None:
    payloads = {
        "cross_tenant_access": {
            "crossTenantAccessPolicy": {"value": [{"displayName": "X"}]},
            "defaultPolicy": {"value": []},
            "partnerConfigurations": {
                "value": [
                    {
                        "tenant_id": "11111111-1111-1111-1111-111111111111",
                        "is_service_provider": False,
                        "b2b_direct_connect_inbound_access": "allowed",
                        "b2b_direct_connect_outbound_access": "blocked",
                        "inbound_trust_mfa_accepted": False,
                    }
                ]
            },
        }
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)
    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next(
        f
        for f in findings
        if f["id"]
        == "cross_tenant_access:partner:11111111-1111-1111-1111-111111111111:b2b_direct_connect_no_mfa"
    )
    mappings = finding["framework_mappings"]
    assert "T1199" in mappings.get("mitre_attack", [])
    assert {"CC6.1", "CC6.3"} <= set(mappings["soc2"])


def test_every_cisa_scuba_id_is_a_current_scuba_policy() -> None:
    """R043: a mapping or catalog id must be the policy version the value rules and ScubaGear exports use."""
    import json
    from pathlib import Path

    configs = Path(__file__).resolve().parent.parent / "configs"
    policies = set(json.loads((configs / "scuba-policy-sections.json").read_text(encoding="utf-8"))["policies"])
    mappings = json.loads((configs / "control-mappings.json").read_text(encoding="utf-8"))
    mapped = {
        (rule_id, control_id)
        for rule_id, mapping in mappings.items()
        if not rule_id.startswith("_") and isinstance(mapping, dict)
        for control_id in mapping.get("cisa_scuba") or []
    }
    assert sorted(item for item in mapped if item[1] not in policies) == []
    catalog = json.loads((configs / "framework-catalog.json").read_text(encoding="utf-8"))
    assert sorted(set(catalog["frameworks"]["cisa_scuba"]["controls"]) - policies) == []
