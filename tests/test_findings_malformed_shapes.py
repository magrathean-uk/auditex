"""M18-T03d: wrong-shaped evidence from the hostman fuzz campaign never raises and never reads as clean.

Each case is the minimised shape behind one offline_replay crash, as a literal fixture (no fuzz dependency). Evidence
that cannot be read is dropped or read as unknown for the unit it affects; none confirms a verdict on it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)


def _snapshot(**payloads: Any) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads)


def _findings(**payloads: Any) -> list[dict[str, Any]]:
    return build_findings([], normalized_snapshot=_snapshot(**payloads), now=AS_OF)


# ---- app credentials: a credential or redirect list that is not a list (findings.py _earliest_state, redirects;
# ---- breach/credentials.py _credentials) ------------------------------------------------------------------------


def test_app_credential_lists_that_are_not_lists_read_as_empty() -> None:
    expired = {"key_id": "k1", "end_date_time": "2020-01-01T00:00:00Z"}
    payloads = {
        "app_credentials": {
            "applicationCredentials": {"value": [
                {"id": "app-1", "app_id": "a1", "password_credentials": 7.5, "key_credentials": 2.5,
                 "redirect_uris": 1.5, "federated_credentials": 3.5, "required_resource_access": 4.5},
                {"id": "app-2", "app_id": "a2", "password_credentials": [expired, 3, None]},
            ]},
            "servicePrincipalCredentials": {"value": [
                {"id": "sp-1", "app_id": "a1", "password_credentials": 7.5, "key_credentials": 2.5,
                 "reply_urls": 1.5, "tags": 6.5},
            ]},
        }
    }

    snapshot = _snapshot(**payloads)
    findings = build_findings([], normalized_snapshot=snapshot, now=AS_OF)

    apps = {row["id"]: row for row in snapshot["application_credential_objects"]["records"]}
    for key in ("password_credentials", "key_credentials", "redirect_uris", "required_resource_access"):
        assert apps["app-1"].get(key, []) == []  # empty lists are compacted away
    assert apps["app-1"]["federated_read_state"] == "unknown"  # unreadable, never "none configured"
    sps = snapshot["service_principal_credential_objects"]["records"]
    assert all(sps[0].get(key, []) == [] for key in ("password_credentials", "key_credentials", "reply_urls", "tags"))
    rules = {(row.get("rule_id"), row.get("affected_objects", [None])[0]) for row in findings}
    assert not any(name in {"app-1", "a1"} and str(rule).startswith("app_credentials.") for rule, name in rules)
    assert any(rule == "app_credentials.secret_expired" for rule, _ in rules)
