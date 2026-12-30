from __future__ import annotations

from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot


def _snapshot_with_rules(rules: list[dict[str, object]]) -> dict[str, object]:
    payloads = {
        "mailbox_forwarding": {
            "messageRules": {"value": rules},
            "mailboxSettings": {"value": []},
        }
    }
    return build_normalized_snapshot(
        tenant_name="acme",
        run_id="run-1",
        collector_payloads=payloads,
    )


def test_findings_flag_external_forwarding_inbox_rule_critical() -> None:
    snapshot = _snapshot_with_rules(
        [
            {
                "rule_id": "rule-1",
                "user_id": "u1",
                "user_principal_name": "alice@contoso.com",
                "display_name": "Forward to external",
                "is_enabled": True,
                "forwards_externally": True,
                "forwards_internally": False,
                "external_recipients": ["attacker@evil.example"],
                "internal_recipients": [],
                "hide_from_user": False,
                "delete_action": False,
            }
        ]
    )

    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next(
        (f for f in findings if f["id"] == "mailbox_forwarding:u1:rule-1:external_forward"), None
    )
    assert finding is not None
    assert finding["severity"] == "critical"


def test_findings_flag_remote_domain_auto_forward_policy() -> None:
    snapshot = build_normalized_snapshot(
        tenant_name="acme",
        run_id="run-1",
        collector_payloads={
            "exchange_policy": {
                "remoteDomains": {
                    "value": [
                        {
                            "Name": "Default",
                            "DomainName": "*",
                            "AutoForwardEnabled": True,
                        },
                        {
                            "Name": "Partner",
                            "DomainName": "partner.example",
                            "AutoForwardEnabled": False,
                        },
                    ]
                },
            }
        },
    )

    findings = build_findings([], normalized_snapshot=snapshot)
    finding = next((f for f in findings if f["rule_id"] == "exchange.remote_domain_auto_forward_enabled"), None)

    assert finding is not None
    assert finding["severity"] == "high"
    assert finding["affected_objects"] == ["Default"]
