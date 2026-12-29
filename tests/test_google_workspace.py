from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from auditex import cli as auditex_cli


def _utc_days_ago(days: int) -> str:
    return (datetime.now(tz=UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sample_payload() -> dict[str, object]:
    return {
        "google_directory": {
            "users": {
                "value": [
                    {
                        "id": "u-admin",
                        "primaryEmail": "admin@example.com",
                        "name": {"fullName": "Admin User"},
                        "isAdmin": True,
                        "isEnforcedIn2Sv": False,
                        "suspended": False,
                    },
                    {
                        "id": "u-user",
                        "primaryEmail": "user@example.com",
                        "name": {"fullName": "Normal User"},
                        "isAdmin": False,
                        "isEnrolledIn2Sv": True,
                    },
                ]
            },
            "groups": {
                "value": [
                    {
                        "id": "g-1",
                        "email": "all@example.com",
                        "name": "All Staff",
                        "whoCanJoin": "ANYONE_CAN_JOIN",
                        "whoCanViewMembership": "ALL_IN_DOMAIN_CAN_VIEW",
                    }
                ]
            },
            "domains": {"value": [{"domainName": "example.com", "verified": True, "isPrimary": True}]},
            "roleAssignments": {"value": [{"roleId": "role-super", "assignedTo": "u-admin"}]},
            "roles": {"value": [{"roleId": "role-super", "roleName": "Super Admin"}]},
            "oauthGrants": {
                "value": [
                    {
                        "userKey": "admin@example.com",
                        "clientId": "oauth-client-1",
                        "displayText": "Risky App",
                        "scopes": [
                            "https://www.googleapis.com/auth/gmail.modify",
                            "https://www.googleapis.com/auth/drive",
                        ],
                    }
                ]
            },
        },
        "google_gmail_settings": {
            "mailboxSettings": {
                "value": [
                    {
                        "userEmail": "admin@example.com",
                        "autoForwarding": {"enabled": True, "emailAddress": "outside@other.test"},
                        "filters": [
                            {
                                "id": "filter-1",
                                "criteria": {"from": "ceo@example.com"},
                                "action": {"forward": "stealth@other.test", "removeLabelIds": ["INBOX"]},
                            }
                        ],
                        "forwardingAddresses": [{"forwardingEmail": "outside@other.test", "verificationStatus": "accepted"}],
                        "sendAs": [{"sendAsEmail": "admin@example.com", "isPrimary": True}],
                        "delegates": [],
                    }
                ]
            }
        },
        "google_alert_center": {
            "alerts": {"value": [{"alertId": "alert-1", "type": "Suspicious login", "severity": "HIGH"}]}
        },
        "google_dns_posture": {
            "domainPosture": {
                "value": [
                    {
                        "domain": "example.com",
                        "spf": {"present": False},
                        "dmarc": {"present": True, "policy": "none"},
                        "dkim": {"selectors_present": [], "selectors_missing": ["google"]},
                    }
                ]
            }
        },
    }


def test_google_offline_run_writes_valid_contract_and_findings(tmp_path: Path) -> None:
    from auditex.google_workspace.run import run_google_offline

    sample_path = tmp_path / "google-sample.json"
    sample_path.write_text(json.dumps(_sample_payload()), encoding="utf-8")

    rc = run_google_offline(
        sample_path=sample_path,
        out=tmp_path,
        tenant_name="Example",
        run_name="google-contract",
        domain="example.com",
        customer_id="C123",
    )

    assert rc == 0
    run_dir = tmp_path / "Example-google-contract"
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    data_handling = json.loads((run_dir / "data-handling.json").read_text(encoding="utf-8"))
    findings = json.loads((run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))

    assert manifest["platform"] == "google_workspace"
    assert manifest["workspace_domain"] == "example.com"
    assert manifest.get("customer_id") is None  # PRIV-CUSTOMER-ID: the configured id never enters the bundle
    assert manifest["data_handling_path"] == "data-handling.json"
    assert data_handling["platform"] == "google_workspace"
    assert data_handling["read_only"] is True
    assert data_handling["content_reads"] is False
    assert data_handling["write_actions"] is False
    assert data_handling["provider_assertions"]["gmail_body_reads"] is False
    assert data_handling["provider_assertions"]["drive_file_content_reads"] is False
    assert data_handling["scope_risk"] == "write_capable_scope_present"
    assert "https://www.googleapis.com/auth/gmail.settings.sharing" not in data_handling["write_capable_scopes"]
    assert data_handling["provider_assertions"]["write_capable_scopes_used_for_read_only_methods"] is True
    assert manifest["contract_status"] == "valid"
    assert validation["valid"] is True, validation["issues"]
    assert {item["rule_id"] for item in findings}.issuperset(
        {
            "google.admin_2sv_not_enforced",
            "google.gmail_external_forwarding",
            "google.gmail_hidden_forwarding_filter",
            "google.oauth_high_risk_scope",
            "google.alert_active",
            "google.dns_dmarc_monitor_only",
        }
    )


def test_google_cli_offline_run_dispatches(tmp_path: Path) -> None:
    sample_path = tmp_path / "google-sample.json"
    sample_path.write_text(json.dumps(_sample_payload()), encoding="utf-8")

    rc = auditex_cli.main(
        [
            "google",
            "run",
            "--offline",
            "--sample",
            str(sample_path),
            "--domain",
            "example.com",
            "--customer-id",
            "C123",
            "--tenant-name",
            "Example",
            "--run-name",
            "cli-google",
            "--out",
            str(tmp_path),
        ]
    )

    assert rc == 0
    manifest = json.loads((tmp_path / "Example-cli-google" / "run-manifest.json").read_text(encoding="utf-8"))
    assert manifest["platform"] == "google_workspace"


def test_google_live_writes_provider_auth_context(tmp_path: Path, monkeypatch) -> None:
    from auditex.google_workspace import run as google_run
    from auditex.google_workspace.run import GoogleRunConfig, run_google_live
    from azure_tenant_audit.collectors.base import CollectorResult

    calls = []

    class _FakeCollector:
        def __init__(self, name: str):
            self.name = name
            self.required_scopes = ("scope://directory.readonly",)

        def run(self, _context):
            calls.append(self.name)
            section = "users" if self.name == "google_directory" else "auditEvents"
            return CollectorResult(
                name=self.name,
                status="ok",
                item_count=1,
                message="ok",
                payload={section: {"value": [{"id": "u1", "primaryEmail": "user@example.com"}]}},
                coverage=[
                    {
                        "collector": self.name,
                        "name": section,
                        "type": "google_api",
                        "status": "ok",
                        "item_count": 1,
                    }
                ],
            )

    collectors = ["google_directory", "google_reports"]
    monkeypatch.setattr(google_run, "REGISTRY", {name: _FakeCollector(name) for name in collectors})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: object())

    rc = run_google_live(
        GoogleRunConfig(
            tenant_name="Example",
            out=tmp_path,
            run_name="google-live-auth",
            domain="example.com",
            customer_id="C123",
            subject="admin@example.com",
            service_account_key=tmp_path / "service-account.json",
            collectors="google_directory, google_reports, google_directory",
        ),
        command_line=["auditex", "google", "run", "--service-account-key", "/secrets/service-account.json"],
    )

    run_dir = tmp_path / "Example-google-live-auth"
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    auth_context = json.loads((run_dir / "auth-context.json").read_text(encoding="utf-8"))
    live_readiness = json.loads((run_dir / "live-readiness.json").read_text(encoding="utf-8"))
    report_pack = json.loads((run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    api_inventory = json.loads((run_dir / "api-inventory.json").read_text(encoding="utf-8"))

    assert rc == 0
    assert calls == collectors
    assert manifest["selected_collectors"] == collectors
    assert manifest["auth_context_path"] == "auth-context.json"
    assert manifest["live_readiness_path"] == "live-readiness.json"
    assert auth_context["platform"] == "google_workspace"
    assert auth_context["auth_mode"] == "domain-delegation"
    assert auth_context["subject"] == "admin@example.com"
    assert auth_context["workspace_domain"] == "example.com"
    assert auth_context["customer_id"] is None
    assert auth_context["scopes"] == ["scope://directory.readonly"]
    assert "service-account.json" not in json.dumps(auth_context)
    assert live_readiness["trust_level"] == "live_verified"
    assert "live-readiness.json" in report_pack["evidence_paths"]
    assert manifest["api_inventory_path"] == "api-inventory.json"
    assert api_inventory["observed_calls"][0]["collector"] == "google_directory"
    assert api_inventory["observed_calls"][0]["content_reads"] is False
    assert api_inventory["safety"]["read_only"] is True


def test_google_probe_writes_summarizable_artifacts(tmp_path: Path, monkeypatch, capsys) -> None:
    from auditex.google_workspace import run as google_run
    from auditex.google_workspace.run import GoogleRunConfig, run_google_probe

    class _FakeCollector:
        name = "google_directory"
        required_scopes = ("scope://directory.readonly",)

    monkeypatch.setattr(google_run, "REGISTRY", {"google_directory": _FakeCollector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: object())
    seen = []

    def preflight(_client, selected, **kwargs):
        seen.extend(selected)
        return [
            {
                "collector": "google_directory",
                "name": "users",
                "status": "ok",
                "item_count": 1,
                "duration_ms": 1,
                "error_class": None,
                "error": None,
            }
        ]

    monkeypatch.setattr(google_run, "build_google_preflight_rows", preflight)

    rc = run_google_probe(
        GoogleRunConfig(
            tenant_name="Example",
            out=tmp_path,
            run_name="google-probe-artifacts",
            domain="example.com",
            customer_id="C123",
            subject="admin@example.com",
            service_account_key=tmp_path / "service-account.json",
            collectors="google_directory, google_directory",
        )
    )

    capsys.readouterr()
    run_dir = tmp_path / "Example-google-probe-artifacts"
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    auth_context = json.loads((run_dir / "auth-context.json").read_text(encoding="utf-8"))
    capability_matrix = json.loads((run_dir / "capability-matrix.json").read_text(encoding="utf-8"))
    toolchain = json.loads((run_dir / "toolchain-readiness.json").read_text(encoding="utf-8"))
    live_readiness = json.loads((run_dir / "live-readiness.json").read_text(encoding="utf-8"))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    report_pack = json.loads((run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    api_inventory = json.loads((run_dir / "api-inventory.json").read_text(encoding="utf-8"))

    assert rc == 0
    assert seen == ["google_directory"]
    assert manifest["platform"] == "google_workspace"
    assert manifest["contract_status"] == "valid"
    assert manifest["probe_mode"] == "domain-delegation"
    assert manifest["capability_matrix_path"] == "capability-matrix.json"
    assert manifest["toolchain_readiness_path"] == "toolchain-readiness.json"
    assert manifest["live_readiness_path"] == "live-readiness.json"
    assert manifest["auth_context_path"] == "auth-context.json"
    assert manifest["provider_adapter_version"] == "2026-05-31"
    assert manifest["api_inventory_recorder_version"] == "2026-05-31"
    assert auth_context["scopes"] == ["scope://directory.readonly"]
    assert "service-account.json" not in json.dumps(auth_context)
    assert capability_matrix[0]["collector"] == "google_directory"
    assert toolchain["google_workspace_libraries"]["status"] == "supported"
    assert live_readiness["trust_level"] == "live_verified"
    assert validation["valid"] is True, validation["issues"]
    assert "preflight.json" in report_pack["evidence_paths"]
    assert "toolchain-readiness.json" in report_pack["evidence_paths"]
    assert manifest["api_inventory_path"] == "api-inventory.json"
    assert api_inventory["observed_calls"][0]["endpoint"] == "users"


@pytest.fixture(params=[(True, 0, "setup_only"), (False, 2, "blocked")], ids=["available", "missing"])
def google_doctor_dependencies(request, monkeypatch) -> tuple[bool, int, str]:
    from auditex.google_workspace import auth as google_auth

    available, code, trust = request.param
    monkeypatch.setattr(google_auth, "_module_available", lambda _module: available)
    return available, code, trust


def test_google_doctor_accepts_run_selection_options(capsys, google_doctor_dependencies) -> None:
    available, expected_code, expected_trust = google_doctor_dependencies

    rc = auditex_cli.main(
        [
            "google",
            "doctor",
            "--collector-preset",
            "everything",
            "--exclude",
            "google_reports",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)

    assert rc == expected_code
    assert payload["dependencies"]["available"] is available
    assert "google_calendar_posture" in payload["selected_collectors"]
    assert "google_reports" not in payload["selected_collectors"]
    assert payload["auth"]["scopes_csv"]
    assert "," in payload["auth"]["scopes_csv"]
    assert payload["auth"]["scopes_csv"].split(",") == payload["auth"]["scopes"]
    assert payload["live_readiness"]["trust_level"] == expected_trust
    if available:
        assert "google_calendar_posture" in payload["live_readiness"]["unverified_collectors"]
    else:
        assert "google_calendar_posture" in payload["live_readiness"]["blocked_collectors"]


def test_google_doctor_plain_output_mentions_live_readiness(capsys, google_doctor_dependencies) -> None:
    available, expected_code, expected_trust = google_doctor_dependencies

    rc = auditex_cli.main(["google", "doctor", "--collector-preset", "identity"])

    output = capsys.readouterr().out

    assert rc == expected_code
    lines = output.splitlines()
    assert f"Google Workspace dependencies: {'ok' if available else 'blocked'}" in lines
    assert f"Live readiness: {expected_trust}" in lines
    assert "OAuth scopes:" in output
    assert "https://www.googleapis.com/auth/admin.directory.user.readonly" in output


def test_google_dependency_status_handles_missing_google_namespace(monkeypatch) -> None:
    from auditex.google_workspace import auth as google_auth

    def fake_find_spec(module: str) -> object | None:
        if module == "google.auth":
            raise ModuleNotFoundError("No module named 'google'")
        return None

    monkeypatch.setattr(google_auth.importlib.util, "find_spec", fake_find_spec)

    status = google_auth.google_dependency_status()

    assert status["available"] is False
    assert status["missing"] == [
        "google-api-python-client",
        "google-auth",
        "google-auth-oauthlib",
    ]


def test_google_capability_rows_include_live_readiness() -> None:
    from auditex.google_workspace.run import (
        build_google_capability_rows,
        build_google_live_readiness,
    )

    capability_rows = build_google_capability_rows(
        ["google_directory", "google_drive_posture"],
        auth_mode="domain-delegation",
        dependency_status={"available": True},
        coverage_rows=[
            {"collector": "google_directory", "name": "users", "status": "ok"},
            {
                "collector": "google_drive_posture",
                "name": "driveFiles",
                "status": "failed",
                "error_class": "insufficient_permissions",
            },
        ],
    )
    readiness = build_google_live_readiness(
        ["google_directory", "google_drive_posture"], capability_rows,
        coverage_rows=[{"collector": "google_directory", "name": "users", "status": "ok", "authenticated_read": True}],
    )

    assert readiness["trust_level"] == "partial"
    assert readiness["trusted_collectors"] == ["google_directory"]
    assert readiness["blocked_collectors"] == ["google_drive_posture"]


def test_google_probe_without_reads_does_not_claim_live_verification(tmp_path: Path, monkeypatch, capsys) -> None:
    from auditex.google_workspace import run as google_run

    class Collector:
        name = "google_directory"
        required_scopes = ("scope://directory.readonly",)

    monkeypatch.setattr(google_run, "REGISTRY", {"google_directory": Collector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: object())
    monkeypatch.setattr(google_run, "build_google_preflight_rows", lambda *_args, **_kwargs: [])
    config = google_run.GoogleRunConfig(
        tenant_name="Example", out=tmp_path, run_name="empty-probe", domain="example.com",
        customer_id="constructed", subject="admin@example.com", collectors="google_directory",
    )

    assert google_run.run_google_probe(config) == 0
    capsys.readouterr()
    run_dir = tmp_path / "Example-empty-probe"
    readiness = json.loads((run_dir / "live-readiness.json").read_text())
    plan = json.loads((run_dir / "audit-plan.json").read_text())
    assert readiness["trust_level"] == "setup_only"
    assert readiness["unverified_collectors"] == ["google_directory"]
    assert plan["quality_gate"]["trusted_gate_count"] == 0
    assert plan["quality_gate"]["status"] == "complete"
    assert plan["evidence_gates"] == readiness["evidence_gates"]
    [ledger] = json.loads((run_dir / "normalized/coverage_ledger.json").read_text())["records"]
    assert (ledger["coverage_status"], ledger["coverage_reason"]) == ("not_run", "no_live_read")


@pytest.mark.parametrize(("case", "count", "trust", "coverage", "reason"), [
    ("empty", 0, "setup_only", "not_run", "no_live_read"),
    ("inactive", 0, "setup_only", "not_run", "no_live_read"),
    ("no-gmail", 0, "setup_only", "not_run", "mail_service_not_enabled"),
    ("settings", 1, "live_verified", "complete_exact_scope", "runtime_success_with_expected_scope"),
])
def test_google_gmail_probe_records_only_settings_it_read(tmp_path: Path, monkeypatch, capsys, case, count, trust, coverage, reason) -> None:
    from auditex.google_workspace import run as google_run

    mailbox_reads = []

    class Client:
        def list_directory(self, resource, *, top):
            assert resource == "users"
            if case == "empty":
                return []
            if case == "inactive":
                users = [{"primaryEmail": "a@example.com", "suspended": True},
                         {"primaryEmail": "b@example.com", "archived": True}]
                return users[:top]
            return [{"primaryEmail": "c@example.com"}]

        def get_gmail_settings_for_user(self, email):
            mailbox_reads.append(email)
            if case == "no-gmail":
                return {"userEmail": email, "mailService": "not_enabled"}
            return {"userEmail": email, "imap": {"enabled": False}}

    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: Client())
    config = google_run.GoogleRunConfig(
        tenant_name="Example", out=tmp_path, run_name="gmail-probe", domain="example.com",
        subject="admin@example.com", collectors="google_gmail_settings",
    )

    assert google_run.run_google_probe(config) == 0
    payload = json.loads(capsys.readouterr().out)
    [preflight] = payload["preflight"]
    assert (preflight["status"], preflight["item_count"], preflight["authenticated_read"]) == ("ok", count, bool(count))
    assert mailbox_reads == (["c@example.com"] if case in {"no-gmail", "settings"} else [])
    run = tmp_path / "Example-gmail-probe"
    readiness = json.loads((run / "live-readiness.json").read_text())
    assert readiness["trust_level"] == trust
    assert readiness["trusted_collectors"] == (["google_gmail_settings"] if count else [])
    [ledger] = json.loads((run / "normalized/coverage_ledger.json").read_text())["records"]
    assert (ledger["coverage_status"], ledger["coverage_reason"]) == (coverage, reason)
    assert preflight.get("live_read") is (None if count else False)


def test_google_live_classifies_query_only_gmail_filter_without_writing_query(tmp_path: Path, monkeypatch) -> None:
    from auditex.google_workspace import run as google_run

    query = 'from:accounts.google.com "private synthetic filter phrase"'

    class Client:
        def list_directory(self, resource, *, top):
            assert resource == "users"
            return [{"primaryEmail": "u@example.com"}]

        def get_gmail_settings_for_user(self, user_email):
            return {"userEmail": user_email, "filters": [
                {"id": "query-only", "criteria": {"query": query}, "action": {"addLabelIds": ["TRASH"]}},
            ]}

    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: Client())
    config = google_run.GoogleRunConfig(
        tenant_name="Example", out=tmp_path, run_name="query-filter", domain="example.com",
        subject="admin@example.com", collectors="google_gmail_settings",
    )

    assert google_run.run_google_live(config) == 0
    run_dir = tmp_path / "Example-query-filter"
    raw = (run_dir / "raw/google_gmail_settings.json").read_text()
    normalized = (run_dir / "normalized/google_mailbox_settings.json").read_text()
    audit_log = (run_dir / "audit-log.jsonl").read_text()
    [raw_mailbox] = json.loads(raw)["mailboxSettings"]["value"]
    [normalized_mailbox] = json.loads(normalized)["records"]
    assert raw_mailbox["filters"][0]["from_security_sender"] is True
    assert normalized_mailbox["filters"][0]["from_security_sender"] is True
    for output in (raw, normalized, audit_log):
        assert "private synthetic filter phrase" not in output
        assert "from:accounts.google.com" not in output
        assert '"query"' not in output


def test_google_live_without_coverage_is_unverified(tmp_path: Path, monkeypatch) -> None:
    from auditex.google_workspace import run as google_run
    from azure_tenant_audit.collectors.base import CollectorResult

    class Collector:
        name = "google_directory"
        required_scopes = ("scope://directory.readonly",)

        def run(self, _context):
            return CollectorResult(name=self.name, status="ok", item_count=0, payload={}, coverage=[])

    monkeypatch.setattr(google_run, "REGISTRY", {"google_directory": Collector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: object())
    config = google_run.GoogleRunConfig(
        tenant_name="Example", out=tmp_path, run_name="no-coverage", domain="example.com",
        customer_id="constructed", subject="admin@example.com", collectors="google_directory",
    )

    assert google_run.run_google_live(config) == 0
    run_dir = tmp_path / "Example-no-coverage"
    readiness = json.loads((run_dir / "live-readiness.json").read_text())
    assert readiness["trust_level"] == "setup_only"
    assert readiness["unverified_collectors"] == ["google_directory"]


def test_google_auth_dependency_status_reports_missing_libs(monkeypatch) -> None:
    from auditex.google_workspace.auth import google_dependency_status

    monkeypatch.setattr("importlib.util.find_spec", lambda _name: None)

    status = google_dependency_status()

    assert status["available"] is False
    assert "google-auth" in status["install_hint"]


def test_google_error_classifier_marks_oauth_scope_blockers() -> None:
    from auditex.google_workspace.client import classify_google_error

    error_class, message = classify_google_error(RuntimeError("unauthorized_client: client not authorized for scopes"))

    assert error_class == "insufficient_permissions"
    assert "unauthorized_client" in message


def test_google_collector_selection_accepts_empty_exclude() -> None:
    from auditex.google_workspace.run import GoogleRunConfig, _selected_collectors

    config = GoogleRunConfig(
        tenant_name="Example",
        out=Path("outputs/google"),
        collector_preset="identity",
        exclude=None,
    )

    assert _selected_collectors(config) == [
        "google_directory", "google_reports", "google_alert_center", "google_policies",
        "google_setting_events", "google_sso_assignments",
    ]


def test_google_doctor_and_guide_keep_the_first_occurrence_of_selected_collectors(tmp_path: Path) -> None:
    from auditex.google_workspace.run import GoogleRunConfig, google_doctor
    from auditex.setup_guide import build_google_setup_guide

    wanted = ["google_reports", "google_directory"]
    requested = [*wanted, wanted[0]]
    configuration = GoogleRunConfig(tenant_name="synthetic", out=tmp_path, collectors=", ".join(requested))
    guide = build_google_setup_guide(collectors=requested)
    doctor = google_doctor(configuration)

    assert guide["selected_collectors"] == doctor["selected_collectors"] == wanted
    with pytest.raises(ValueError, match="not_registered"):
        build_google_setup_guide(collectors=[*requested, "not_registered"])


def test_google_command_line_scrubs_local_secret_paths() -> None:
    from auditex.google_workspace.run import scrub_google_command_line

    scrubbed = scrub_google_command_line(
        [
            "auditex",
            "google",
            "run",
            "--service-account-key",
            "/secrets/key.json",
            "--oauth-client=/secrets/oauth.json",
            "--token-cache",
            "/secrets/token.json",
        ]
    )

    rendered = " ".join(scrubbed)
    assert "/secrets" not in rendered
    assert rendered.count("***redacted***") == 3


def test_google_diagnostic_findings_have_unique_ids() -> None:
    from auditex.google_workspace.findings import build_google_findings

    findings = build_google_findings(
        {"snapshot": {"workspace_domain": "example.com"}},
        diagnostics=[
            {"collector": "google_directory", "name": "users", "error_class": "client_error"},
            {"collector": "google_gmail_settings", "name": "users", "error_class": "client_error"},
        ],
    )

    ids = [item["id"] for item in findings if item["rule_id"] == "google.collector_issue"]
    assert sorted(ids) == [
        "google.collector_issue:google_directory:users",
        "google.collector_issue:google_gmail_settings:users",
    ]


def test_google_collector_handles_paginated_fake_client() -> None:
    from auditex.google_workspace.collectors import GoogleDirectoryCollector

    class _FakeClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def list_directory(self, resource: str, **_kwargs):
            self.calls.append(("directory", resource))
            if resource == "users":
                return [{"id": "u-1", "primaryEmail": "user@example.com"}]
            if resource == "groups":
                return [{"id": "g-1", "email": "all@example.com"}]
            return []

        def list_group_members(self, group_email: str, **_kwargs):
            self.calls.append(("members", group_email))
            return [{"id": "u-1", "email": "user@example.com"}]

        def list_user_tokens(self, user_key: str, **_kwargs):
            self.calls.append(("tokens", user_key))
            return [{"clientId": "oauth-client-1", "scopes": ["scope-a"]}]

    result = GoogleDirectoryCollector().run({"client": _FakeClient(), "top": 10, "domain": "example.com"})

    assert result.status == "ok"
    assert result.payload["users"]["value"][0]["primaryEmail"] == "user@example.com"
    assert result.payload["groupMembers"]["value"][0]["groupEmail"] == "all@example.com"
    assert result.payload["oauthGrants"]["value"][0]["userKey"] == "user@example.com"


def test_google_directory_collector_keeps_group_member_errors() -> None:
    from auditex.google_workspace.collectors import GoogleDirectoryCollector

    class _FakeClient:
        def list_directory(self, resource: str, **_kwargs):
            if resource == "users":
                return []
            if resource == "groups":
                return [{"id": "g-1", "email": "all@example.com"}]
            return []

        def list_group_members(self, group_email: str, **_kwargs):
            raise RuntimeError(f"403 members denied for {group_email}")

    result = GoogleDirectoryCollector().run({"client": _FakeClient(), "top": 10, "domain": "example.com"})

    assert result.status == "partial"
    assert result.payload["groupMembers"]["value"] == []
    assert result.payload["groupMembersErrors"]["value"] == [
        {
            "groupEmail": "all@example.com",
            "error_class": "client_error",
            "error": "403 members denied for all@example.com",
        }
    ]


def test_google_directory_collector_takes_the_aliases_from_the_users_list() -> None:
    from auditex.google_workspace.collectors import GoogleDirectoryCollector

    class _FakeClient:
        def list_directory(self, resource: str, **_kwargs):
            if resource == "users":
                return [{
                    "id": "u-1", "primaryEmail": "user@example.com", "aliases": ["sales@example.com"],
                    "nonEditableAliases": ["user@example.com.test-google-a.com"],
                }]
            return []

        def list_user_aliases(self, user_key: str, **_kwargs):
            raise AssertionError(f"a call for {user_key}")

    result = GoogleDirectoryCollector().run({"client": _FakeClient(), "top": 10, "domain": "example.com"})

    assert result.status == "ok"
    owner = {"userKey": "user@example.com", "id": "u-1", "primaryEmail": "user@example.com"}
    assert result.payload["aliases"]["value"] == [
        {**owner, "alias": "sales@example.com"}, {**owner, "alias": "user@example.com.test-google-a.com"}]
    assert not [row for row in result.coverage if row["name"].startswith("aliases")]


def test_google_directory_collector_keeps_oauth_grant_errors() -> None:
    from auditex.google_workspace.collectors import GoogleDirectoryCollector

    class _FakeClient:
        def list_directory(self, resource: str, **_kwargs):
            if resource == "users":
                return [{"id": "u-1", "primaryEmail": "user@example.com"}]
            return []

        def list_user_tokens(self, user_key: str, **_kwargs):
            raise RuntimeError(f"403 token denied for {user_key}")

    result = GoogleDirectoryCollector().run({"client": _FakeClient(), "top": 10, "domain": "example.com"})

    assert result.status == "partial"
    assert result.payload["oauthGrants"]["value"] == []
    assert result.payload["oauthGrantsErrors"]["value"] == [
        {
            "userKey": "user@example.com",
            "error_class": "client_error",
            "error": "403 token denied for user@example.com",
        }
    ]


def test_google_collector_top_zero_means_unbounded_collection() -> None:
    from auditex.google_workspace.collectors import GoogleDirectoryCollector

    class _FakeClient:
        def __init__(self) -> None:
            self.top_values: list[int | None] = []

        def list_directory(self, resource: str, **kwargs):
            self.top_values.append(kwargs.get("top"))
            if resource == "users":
                return [{"id": "u-1", "primaryEmail": "user@example.com"}]
            if resource == "groups":
                return [{"id": "g-1", "email": "all@example.com"}]
            return []

        def list_group_members(self, _group_email: str, **kwargs):
            self.top_values.append(kwargs.get("top"))
            return [{"id": "u-1", "email": "user@example.com"}]

        def list_user_tokens(self, _user_key: str, **kwargs):
            self.top_values.append(kwargs.get("top"))
            return []

    fake = _FakeClient()
    result = GoogleDirectoryCollector().run({"client": fake, "top": 0, "domain": "example.com"})

    assert result.status == "ok"
    assert fake.top_values
    assert set(fake.top_values) == {None}


def test_google_capability_rows_include_scopes_and_endpoint_failures() -> None:
    from auditex.google_workspace.run import build_google_capability_rows

    rows = build_google_capability_rows(
        ["google_directory", "google_drive_posture"],
        auth_mode="domain-delegation",
        dependency_status={"available": True},
        coverage_rows=[
            {
                "collector": "google_drive_posture",
                "name": "driveFiles",
                "status": "failed",
                "error_class": "insufficient_permissions",
            }
        ],
    )

    by_collector = {row["collector"]: row for row in rows}
    assert "https://www.googleapis.com/auth/admin.directory.user.readonly" in by_collector["google_directory"]["required_permissions"]
    assert "https://www.googleapis.com/auth/drive.metadata.readonly" in by_collector["google_drive_posture"]["required_permissions"]
    # The scope that can read file contents serves the shared drive list alone, so no other Drive read lacks it.
    assert "https://www.googleapis.com/auth/drive.readonly" not in by_collector["google_drive_posture"]["required_permissions"]
    assert by_collector["google_directory"]["status"] == "supported"
    assert by_collector["google_drive_posture"]["status"] == "blocked_by_scope"
    assert by_collector["google_drive_posture"]["blocker_kind"] == "auth_scope"
    assert by_collector["google_drive_posture"]["next_step"]
    assert by_collector["google_drive_posture"]["missing_permissions"] == [
        "https://www.googleapis.com/auth/drive.metadata.readonly",
    ]


def test_google_preflight_checks_real_endpoints_with_fake_client() -> None:
    from auditex.google_workspace.run import build_google_preflight_rows

    class _Resp:
        status = 403

    class _FakeClient:
        def list_directory(self, resource: str, **_kwargs):
            if resource == "users":
                return [{"id": "u-1"}]
            raise AssertionError(resource)

        def list_alerts(self, **_kwargs):
            exc = RuntimeError("denied")
            exc.resp = _Resp()
            raise exc

        def list_drive_files(self, **_kwargs):
            return [{"id": "file-1"}]

        def list_shared_drives(self, **_kwargs):
            return [{"id": "drive-1"}]

    rows = build_google_preflight_rows(
        _FakeClient(),
        ["google_directory", "google_alert_center", "google_drive_posture"],
        domain="example.com",
        top=1,
    )

    by_collector = {row["collector"]: row for row in rows}
    by_name = {row["name"]: row for row in rows}
    assert by_collector["google_directory"]["status"] == "ok"
    assert by_collector["google_alert_center"]["status"] == "failed"
    assert by_collector["google_alert_center"]["error_class"] == "insufficient_permissions"
    assert by_name["driveFiles"]["status"] == "ok"
    assert by_name["sharedDrives"]["status"] == "ok"


def test_google_capability_rows_mark_successful_preflight_exact() -> None:
    from auditex.google_workspace.run import build_google_capability_rows

    rows = build_google_capability_rows(
        ["google_directory"],
        auth_mode="domain-delegation",
        dependency_status={"available": True},
        coverage_rows=[{"collector": "google_directory", "name": "users", "status": "ok", "authenticated_read": True}],
    )

    assert rows[0]["status"] == "supported_exact_scope"
    assert rows[0]["reason"] == "runtime_preflight_ok"


def test_google_normalized_snapshot_marks_top_limited_sections() -> None:
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    snapshot = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        collector_payloads={"google_directory": {"users": {"value": [{"id": "u-1", "primaryEmail": "a@example.com"}]}}},
        domain="example.com",
        customer_id="C123",
        result_rows=[{"name": "google_directory", "status": "partial", "item_count": 500}],
        coverage_rows=[
            {
                "collector": "google_directory",
                "name": "users",
                "status": "partial",
                "item_count": 500,
                "result_limit": 500,
                "collection_truncated": True,
                "truncation_reason": "operator_limit",
            }
        ],
        top_limit=500,
    )["snapshot"]

    assert snapshot["top_limit"] == 500
    assert snapshot["sample_truncated"] is True
    assert snapshot["truncated_sections"] == ["google_directory.users"]


def test_google_alert_severity_and_status_read_metadata_with_legacy_fallback() -> None:
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    result = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        collector_payloads={
            "google_alert_center": {
                "alerts": {
                    "value": [
                        {"alertId": "a-meta", "type": "T", "createTime": "2026-01-01T00:00:00Z",
                         "metadata": {"severity": "HIGH", "status": "NOT_STARTED"}},
                        {"alertId": "a-legacy", "type": "T", "severity": "LOW", "status": "CLOSED"},
                    ]
                }
            }
        },
        domain="example.com",
        customer_id="C123",
    )
    rows = {r["id"]: r for r in result["google_alerts"]["records"]}
    assert (rows["a-meta"]["severity"], rows["a-meta"]["status"]) == ("HIGH", "NOT_STARTED")
    assert (rows["a-legacy"]["severity"], rows["a-legacy"]["status"]) == ("LOW", "CLOSED")


def test_google_role_assignment_carries_the_assignee_type_as_read() -> None:
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    result = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        collector_payloads={"google_directory": {"roleAssignments": {"value": [
            {"roleAssignmentId": "ra1", "roleId": "r1", "assignedTo": "u1", "assigneeType": "user"},
            {"roleAssignmentId": "ra2", "roleId": "r1", "assignedTo": "g1", "assigneeType": "group"},
            {"roleAssignmentId": "ra3", "roleId": "r1", "assignedTo": "u3"},
            {"roleAssignmentId": "ra4", "roleId": "r1", "assignedTo": "u4", "assigneeType": None},
        ]}}},
        domain="example.com",
        customer_id="C123",
    )
    rows = {r["id"]: r for r in result["google_role_assignments"]["records"]}
    assert rows["ra1"]["assignee_type"] == "user"
    assert rows["ra2"]["assignee_type"] == "group"
    assert "assignee_type" not in rows["ra3"] and "assignee_type" not in rows["ra4"]


def test_google_drive_and_group_settings_findings_from_sample() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_drive_posture": {
                "driveFiles": {
                    "value": [
                        {
                            "id": "file-1",
                            "name": "Payroll",
                            "mimeType": "application/vnd.google-apps.spreadsheet",
                            "permissions": [{"type": "anyone", "role": "reader", "allowFileDiscovery": False}],
                        },
                        {
                            "id": "file-2",
                            "name": "Public Handbook",
                            "mimeType": "application/vnd.google-apps.document",
                            "permissions": [{"type": "anyone", "role": "reader", "allowFileDiscovery": True}],
                        }
                    ]
                },
                "sharedDrives": {"value": []},
            },
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "all@example.com",
                            "allowExternalMembers": "true",
                            "whoCanPostMessage": "ANYONE_CAN_POST",
                            "messageModerationLevel": "MODERATE_NONE",
                        }
                    ]
                }
            },
        },
    )

    rule_ids = {finding["rule_id"] for finding in build_google_findings(normalized)}

    assert "google.drive_anyone_with_link" in rule_ids
    assert "google.drive_public_discoverable" in rule_ids
    assert "google.group_external_members_allowed" in rule_ids
    assert "google.group_anyone_can_post" in rule_ids
    assert "google.group_anyone_can_post_unmoderated" in rule_ids


def test_google_group_public_posting_moderation_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "all@example.com",
                            "whoCanPostMessage": "ANYONE_CAN_POST",
                            "messageModerationLevel": "MODERATE_NONE",
                        },
                        {
                            "email": "reviewed@example.com",
                            "whoCanPostMessage": "ANYONE_CAN_POST",
                            "messageModerationLevel": "MODERATE_NON_MEMBERS",
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.group_anyone_can_post_unmoderated"]

    assert len(findings) == 1
    assert findings[0]["returned_value"] == {
        "email": "all@example.com",
        "whoCanPostMessage": "ANYONE_CAN_POST",
        "messageModerationLevel": "MODERATE_NONE",
    }


def test_google_group_domain_posting_findings() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "staff@example.com",
                            "whoCanPostMessage": "ALL_IN_DOMAIN_CAN_POST",
                            "messageModerationLevel": "MODERATE_NONE",
                        },
                        {
                            "email": "reviewed@example.com",
                            "whoCanPostMessage": "ALL_IN_DOMAIN_CAN_POST",
                            "messageModerationLevel": "MODERATE_NON_MEMBERS",
                        },
                    ]
                }
            }
        },
    )

    findings = build_google_findings(normalized)
    rule_ids = {item["rule_id"] for item in findings}
    unmoderated = [item for item in findings if item["rule_id"] == "google.group_domain_can_post_unmoderated"]

    assert "google.group_domain_can_post" in rule_ids
    assert len(unmoderated) == 1
    assert unmoderated[0]["returned_value"] == {
        "email": "staff@example.com",
        "whoCanPostMessage": "ALL_IN_DOMAIN_CAN_POST",
        "messageModerationLevel": "MODERATE_NONE",
    }


@pytest.mark.parametrize("posting", ["ANYONE_CAN_POST", "ALL_IN_DOMAIN_CAN_POST"])
@pytest.mark.parametrize("moderation", [{}, {"messageModerationLevel": ""}, {"messageModerationLevel": "UNKNOWN"},
                                        {"messageModerationLevel": "MODERATE_NEW_MEMBERS"}, {"messageModerationLevel": False}])
def test_google_reports_broad_posting_without_claiming_unobserved_unmoderated_posting(posting, moderation) -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example", run_id="run1", domain="example.com", customer_id="C123",
        collector_payloads={"google_groups_settings": {"groupSettings": {"value": [
            {"email": "all@example.com", "whoCanPostMessage": posting, **moderation},
        ]}}},
    )
    rule_ids = {item["rule_id"] for item in build_google_findings(normalized)}
    rule = "google.group_anyone_can_post" if posting == "ANYONE_CAN_POST" else "google.group_domain_can_post"
    assert rule in rule_ids and f"{rule}_unmoderated" not in rule_ids


def test_google_drive_external_permission_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_drive_posture": {
                "driveFiles": {
                    "value": [
                        {
                            "id": "file-1",
                            "name": "Board plan",
                            "permissions": [
                                {"id": "p-internal", "type": "user", "role": "reader", "emailAddress": "alice@example.com"},
                                {"id": "p-external", "type": "user", "role": "writer", "emailAddress": "consultant@other.test"},
                                {"id": "p-domain", "type": "domain", "role": "reader", "domain": "other.test"},
                            ],
                        }
                    ]
                },
            }
        },
    )

    findings = [finding for finding in build_google_findings(normalized) if finding["rule_id"] == "google.drive_external_permission"]

    assert len(findings) == 2
    assert {finding["severity"] for finding in findings} == {"high", "medium"}
    assert all("other.test" in str(finding["returned_value"]) for finding in findings)


def test_google_drive_domain_permission_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_drive_posture": {
                "driveFiles": {
                    "value": [
                        {
                            "id": "file-1",
                            "name": "Domain Shared Playbook",
                            "permissions": [
                                {"id": "p-domain", "type": "domain", "role": "reader", "domain": "example.com"},
                            ],
                        }
                    ]
                },
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.drive_domain_permission")

    assert finding["severity"] == "medium"
    assert finding["returned_value"]["permission"]["domain"] == "example.com"


def test_google_group_anyone_can_join_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "groups": {
                    "value": [
                        {
                            "id": "g-all",
                            "email": "all@example.com",
                            "name": "All Staff",
                            "whoCanJoin": "ANYONE_CAN_JOIN",
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.group_anyone_can_join")

    assert finding["severity"] == "medium"
    assert finding["returned_value"] == "all@example.com"


def test_google_group_anyone_can_join_from_group_settings_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "all@example.com",
                            "whoCanJoin": "ANYONE_CAN_JOIN",
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.group_anyone_can_join")

    assert finding["severity"] == "medium"
    assert finding["collector"] == "google_groups_settings"
    assert finding["returned_value"] == "all@example.com"
    assert finding["evidence_refs"][0]["artifact_path"] == "normalized/google_group_settings.json"


def test_google_group_domain_can_join_from_group_settings_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "staff@example.com",
                            "whoCanJoin": "ALL_IN_DOMAIN_CAN_JOIN",
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.group_domain_can_join")

    assert finding["severity"] == "medium"
    assert finding["collector"] == "google_groups_settings"
    assert finding["returned_value"] == "staff@example.com"
    assert finding["evidence_refs"][0]["artifact_path"] == "normalized/google_group_settings.json"


def test_google_shared_drive_external_members_allowed_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_drive_posture": {
                "sharedDrives": {
                    "value": [
                        {
                            "id": "drive-1",
                            "name": "External Projects",
                            "restrictions": {"domainUsersOnly": False},
                        },
                        {
                            "id": "drive-2",
                            "name": "Internal Only",
                            "restrictions": {"domainUsersOnly": True},
                        },
                    ]
                }
            }
        },
    )

    findings = [
        finding
        for finding in build_google_findings(normalized)
        if finding["rule_id"] == "google.shared_drive_external_members_allowed"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["affected_objects"] == ["drive-1"]


def test_google_external_group_member_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "groupMembers": {
                    "value": [
                        {
                            "groupEmail": "all@example.com",
                            "id": "member-1",
                            "email": "external@other.test",
                            "role": "MEMBER",
                            "type": "USER",
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.group_external_member")

    assert finding["severity"] == "medium"
    assert finding["affected_objects"] == ["external@other.test"]


def test_google_group_member_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "groupMembersErrors": {
                    "value": [
                        {
                            "groupEmail": "all@example.com",
                            "error_class": "insufficient_permissions",
                            "error": "member scope missing",
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_directory"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "group-members",
        "object_count": 1,
        "objects": ["all@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "member scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_group_member_errors.json"


def test_google_group_public_visibility_findings() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "all@example.com",
                            "whoCanViewGroup": "ANYONE_CAN_VIEW",
                            "whoCanViewMembership": "ANYONE_CAN_VIEW",
                        },
                        {
                            "email": "staff@example.com",
                            "whoCanViewGroup": "ALL_MANAGERS_CAN_VIEW",
                            "whoCanViewMembership": "ALL_MEMBERS_CAN_VIEW",
                        },
                    ]
                }
            }
        },
    )

    findings = build_google_findings(normalized)
    rule_ids = {finding["rule_id"] for finding in findings}

    assert "google.group_public_view" in rule_ids
    assert "google.group_public_membership" in rule_ids


def test_google_group_domain_visibility_findings() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettings": {
                    "value": [
                        {
                            "email": "staff@example.com",
                            "whoCanViewGroup": "ALL_IN_DOMAIN_CAN_VIEW",
                            "whoCanViewMembership": "ALL_IN_DOMAIN_CAN_VIEW",
                        }
                    ]
                }
            }
        },
    )

    findings = build_google_findings(normalized)
    rule_ids = {finding["rule_id"] for finding in findings}

    assert "google.group_domain_view" in rule_ids
    assert "google.group_domain_membership" in rule_ids


def test_google_group_settings_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_groups_settings": {
                "groupSettingsErrors": {
                    "value": [
                        {
                            "email": "staff@example.com",
                            "error_class": "insufficient_permissions",
                            "error": "group settings scope missing",
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_groups_settings"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "group-settings",
        "object_count": 1,
        "objects": ["staff@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "group settings scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_group_setting_errors.json"


def test_google_gmail_protocol_and_external_send_as_findings() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "admin@example.com",
                            "imap": {"enabled": True},
                            "pop": {"accessWindow": "allMail"},
                            "sendAs": [
                                {
                                    "sendAsEmail": "billing@other.test",
                                    "verificationStatus": "accepted",
                                    "isPrimary": False,
                                },
                                {
                                    "sendAsEmail": "ops@other.test",
                                    "verificationStatus": "accepted",
                                    "isPrimary": False,
                                }
                            ],
                        }
                    ]
                }
            }
        },
    )

    findings = build_google_findings(normalized)
    rule_ids = {finding["rule_id"] for finding in findings}
    send_as_ids = [finding["id"] for finding in findings if finding["rule_id"] == "google.gmail_external_send_as"]

    assert "google.gmail_imap_enabled" in rule_ids
    assert "google.gmail_pop_enabled" in rule_ids
    assert "google.gmail_external_send_as" in rule_ids
    assert len(send_as_ids) == 2
    assert len(set(send_as_ids)) == 2


def test_google_oauth_grant_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "oauthGrantsErrors": {
                    "value": [
                        {
                            "userKey": "admin@example.com",
                            "error_class": "insufficient_permissions",
                            "error": "token scope missing",
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_directory"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "oauth-grants",
        "object_count": 1,
        "objects": ["admin@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "token scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_oauth_grant_errors.json"


def test_google_alias_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "aliasesErrors": {
                    "value": [
                        {
                            "userKey": "admin@example.com",
                            "error_class": "insufficient_permissions",
                            "error": "alias scope missing",
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_directory"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "aliases",
        "object_count": 1,
        "objects": ["admin@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "alias scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_alias_errors.json"


def test_google_gmail_external_forwarding_address_ready_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "admin@example.com",
                            "forwardingAddresses": [
                                {"forwardingEmail": "ok@example.com", "verificationStatus": "accepted"},
                                {"forwardingEmail": "ready@other.test", "verificationStatus": "accepted"},
                            ],
                        }
                    ]
                }
            }
        },
    )

    findings = [
        finding
        for finding in build_google_findings(normalized)
        if finding["rule_id"] == "google.gmail_external_forwarding_address_ready"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["returned_value"] == "ready@other.test"
    assert findings[0]["id"].endswith(":ready@other.test")


def test_google_gmail_external_delegate_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "delegates": [
                                {"delegateEmail": "bob@example.com", "verificationStatus": "accepted"},
                                {"delegateEmail": "assistant@other.test", "verificationStatus": "accepted"},
                            ],
                        }
                    ]
                }
            }
        },
    )

    findings = [finding for finding in build_google_findings(normalized) if finding["rule_id"] == "google.gmail_external_delegate"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == "assistant@other.test"


def test_google_gmail_delegate_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "delegates_error": {
                                "error_class": "insufficient_permissions",
                                "error": "delegates scope missing",
                            },
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_gmail_settings"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "delegates",
        "object_count": 1,
        "objects": ["alice@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "delegates scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_mailbox_settings.json"


def test_google_gmail_send_as_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "sendAs_error": {
                                "error_class": "insufficient_permissions",
                                "error": "sendAs scope missing",
                            },
                            "imap": {"enabled": True},
                        }
                    ]
                }
            }
        },
    )

    findings = build_google_findings(normalized)
    issues = [
        item
        for item in findings
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_gmail_settings"
    ]
    (imap,) = [item for item in findings if item["rule_id"] == "google.gmail_imap_enabled"]

    (issue,) = issues
    assert issue["severity"] == "high"
    assert issue["returned_value"] == {
        "surface": "send-as",
        "object_count": 1,
        "objects": ["alice@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "sendAs scope missing", "count": 1}],
    }
    assert issue["evidence_refs"][0]["artifact_path"] == "normalized/google_mailbox_settings.json"
    assert imap["returned_value"] == {"enabled": True}


def test_google_gmail_filter_external_forwarding_finding() -> None:
    from auditex.google_workspace.findings import (
        build_google_findings,
        google_rule_metadata,
    )
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "filters": [
                                {
                                    "id": "filter-plain",
                                    "criteria": {"from": "finance@example.com"},
                                    "action": {"forward": "outside@other.test"},
                                }
                            ],
                        }
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.gmail_filter_external_forwarding"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["title"] == google_rule_metadata()["google.gmail_filter_external_forwarding"]["title"]
    assert findings[0]["description"] == google_rule_metadata()["google.gmail_filter_external_forwarding"]["description"]
    assert findings[0]["returned_value"] == "outside@other.test"
    assert findings[0]["affected_objects"] == ["alice@example.com"]
    assert findings[0]["id"].endswith(":filter-plain")


def test_google_gmail_hidden_forwarding_filter_finding() -> None:
    from auditex.google_workspace.findings import (
        build_google_findings,
        google_rule_metadata,
    )
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "filters": [
                                {
                                    "id": "filter-hidden",
                                    "criteria": {"from": "finance@example.com"},
                                    "action": {"forward": "stealth@other.test", "removeLabelIds": ["INBOX"]},
                                }
                            ],
                        }
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.gmail_hidden_forwarding_filter"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["title"] == google_rule_metadata()["google.gmail_hidden_forwarding_filter"]["title"]
    assert findings[0]["description"] == google_rule_metadata()["google.gmail_hidden_forwarding_filter"]["description"]
    assert findings[0]["returned_value"] == "stealth@other.test"
    assert findings[0]["affected_objects"] == ["alice@example.com"]
    assert findings[0]["id"].endswith(":filter-hidden")


def test_google_gmail_vacation_external_reply_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_gmail_settings": {
                "mailboxSettings": {
                    "value": [
                        {
                            "userEmail": "alice@example.com",
                            "vacation": {
                                "enableAutoReply": True,
                                "restrictToContacts": False,
                                "restrictToDomain": False,
                                "responseSubject": "OOO",
                                "responseBodyPlainText": "Away",
                            },
                        }
                    ]
                }
            }
        },
    )

    findings = [finding for finding in build_google_findings(normalized) if finding["rule_id"] == "google.gmail_vacation_external_reply"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["returned_value"] == {
        "enableAutoReply": True,
        "restrictToContacts": False,
        "restrictToDomain": False,
    }


def test_google_findings_use_rule_catalog_metadata() -> None:
    from auditex.google_workspace.findings import (
        build_google_findings,
        google_rule_metadata,
    )

    normalized = {
        "snapshot": {"workspace_domain": "example.com"},
        "google_mailbox_settings": {
            "records": [
                {
                    "id": "mailbox:admin@example.com",
                    "user_email": "admin@example.com",
                    "auto_forwarding": {"enabled": True, "emailAddress": "outside@other.test"},
                }
            ]
        },
    }

    finding = next(
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.gmail_external_forwarding"
    )
    metadata = google_rule_metadata()["google.gmail_external_forwarding"]

    assert finding["description"] == metadata["description"]
    assert finding["impact"] == metadata["impact"]
    assert finding["expected_value"] == metadata["expected_value"]
    assert finding["references"] == metadata["references"]
    assert finding["control_ids"] == metadata["control_ids"]
    assert finding["id"].endswith(":outside@other.test")


def test_google_calendar_posture_collector_uses_fake_client() -> None:
    from auditex.google_workspace.collectors import GoogleCalendarPostureCollector

    class _FakeClient:
        def __init__(self) -> None:
            self.acl_calls: list[str] = []

        def list_calendar_resources(self, **_kwargs):
            return [
                {
                    "resourceId": "room-1",
                    "resourceName": "Board Room",
                    "resourceEmail": "room-1@example.com",
                }
            ]

        def list_calendar_list(self, **_kwargs):
            return [{"id": "team@example.com", "summary": "Team Calendar", "accessRole": "owner"}]

        def list_calendar_acl(self, calendar_id: str, **_kwargs):
            self.acl_calls.append(calendar_id)
            return [
                {
                    "id": f"default:{calendar_id}",
                    "scope": {"type": "default"},
                    "role": "reader",
                }
            ]

    client = _FakeClient()
    result = GoogleCalendarPostureCollector().run({"client": client, "top": 10})

    assert result.status == "ok"
    assert result.payload["calendarResources"]["value"][0]["resourceEmail"] == "room-1@example.com"
    assert result.payload["calendarAcls"]["value"][0]["calendarId"] == "team@example.com"
    assert result.payload["calendarAcls"]["value"][1]["calendarId"] == "room-1@example.com"
    assert client.acl_calls == ["team@example.com", "room-1@example.com"]


def test_google_calendar_posture_collector_keeps_acl_errors() -> None:
    from auditex.google_workspace.collectors import GoogleCalendarPostureCollector

    class _FakeClient:
        def list_calendar_resources(self, **_kwargs):
            return []

        def list_calendar_list(self, **_kwargs):
            return [{"id": "team@example.com", "summary": "Team Calendar", "accessRole": "owner"}]

        def list_calendar_acl(self, calendar_id: str, **_kwargs):
            raise RuntimeError(f"403 acl denied for {calendar_id}")

    result = GoogleCalendarPostureCollector().run({"client": _FakeClient(), "top": 10})

    assert result.status == "partial"
    assert result.payload["calendarAcls"]["value"] == []
    assert result.payload["calendarAclsErrors"]["value"] == [
        {
            "calendarId": "team@example.com",
            "error_class": "client_error",
            "error": "403 acl denied for team@example.com",
        }
    ]


def test_google_calendar_posture_collector_marks_a_calendar_id_two_calendars_share() -> None:
    """GWS-R4: the API names a calendar only by its id, so an id two calendars share is read once and its ACLs cannot
    be given to either: that read is incomplete (partial, with an ACL error row), never a silent success. A room
    listed as a resource and as a calendar is one calendar."""
    from auditex.google_workspace.collectors import GoogleCalendarPostureCollector

    class _FakeClient:
        def __init__(self) -> None:
            self.acl_calls: list[str] = []

        def list_calendar_resources(self, **_kwargs):
            return [{"resourceId": "room-1", "resourceEmail": "room-1@example.com"}]

        def list_calendar_list(self, **_kwargs):
            return [
                {"id": "room-1@example.com", "summary": "Board Room"},
                {"id": "ops@example.com", "summary": "Operations one"},
                {"id": "ops@example.com", "summary": "Operations two"},
            ]

        def list_calendar_acl(self, calendar_id: str, **_kwargs):
            self.acl_calls.append(calendar_id)
            return [{"id": "domain:example.com", "scope": {"type": "domain", "value": "example.com"}, "role": "reader"}]

    client = _FakeClient()
    result = GoogleCalendarPostureCollector().run({"client": client, "top": 10})

    assert client.acl_calls == ["room-1@example.com", "ops@example.com"]
    assert result.status == "partial"
    rows = {row["name"]: row for row in result.coverage}
    assert rows["calendarAcls:room-1@example.com"]["status"] == "ok"
    assert rows["calendarAcls:ops@example.com"]["status"] == "partial"
    assert rows["calendarAcls:ops@example.com"]["error_class"] == "malformed_response"
    assert [row["calendarId"] for row in result.payload["calendarAclsErrors"]["value"]] == ["ops@example.com"]
    assert len(result.payload["calendarAcls"]["value"]) == 2


def test_google_calendar_findings_from_sample() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_calendar_posture": {
                "calendarResources": {
                    "value": [
                        {
                            "resourceId": "room-1",
                            "resourceName": "Board Room",
                            "resourceEmail": "room-1@example.com",
                        }
                    ]
                },
                "calendars": {
                    "value": [{"id": "team@example.com", "summary": "Team Calendar", "accessRole": "owner"}]
                },
                "calendarAcls": {
                    "value": [
                        {
                            "calendarId": "team@example.com",
                            "id": "default",
                            "scope": {"type": "default"},
                            "role": "reader",
                        },
                        {
                            "calendarId": "team@example.com",
                            "id": "user:external@other.test",
                            "scope": {"type": "user", "value": "external@other.test"},
                            "role": "writer",
                        },
                        {
                            "calendarId": "team@example.com",
                            "id": "domain:example.com",
                            "scope": {"type": "domain", "value": "example.com"},
                            "role": "reader",
                        },
                    ]
                },
            }
        },
    )

    rule_ids = {finding["rule_id"] for finding in build_google_findings(normalized)}

    assert "google.calendar_public_acl" in rule_ids
    assert "google.calendar_external_acl" in rule_ids
    assert "google.calendar_domain_acl" in rule_ids


def test_google_calendar_acl_visibility_gap_emits_collector_issue() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_calendar_posture": {
                "calendarAclsErrors": {
                    "value": [
                        {
                            "calendarId": "team@example.com",
                            "error_class": "insufficient_permissions",
                            "error": "calendar acl scope missing",
                        }
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.collector_issue" and item["collector"] == "google_calendar_posture"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["returned_value"] == {
        "surface": "calendar-acls",
        "object_count": 1,
        "objects": ["team@example.com"],
        "objects_truncated": False,
        "error_classes": {"insufficient_permissions": 1},
        "errors": [{"error_class": "insufficient_permissions", "error": "calendar acl scope missing", "count": 1}],
    }
    assert findings[0]["evidence_refs"][0]["artifact_path"] == "normalized/google_calendar_acl_errors.json"


def test_google_admin_resilience_findings() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    single_admin = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "users": {
                    "value": [
                        {
                            "id": "admin-1",
                            "primaryEmail": "admin1@example.com",
                            "isAdmin": True,
                            "isEnforcedIn2Sv": True,
                        }
                    ]
                }
            }
        },
    )
    many_admins = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "users": {
                    "value": [
                        {
                            "id": f"admin-{index}",
                            "primaryEmail": f"admin{index}@example.com",
                            "isAdmin": True,
                            "isEnforcedIn2Sv": True,
                        }
                        for index in range(6)
                    ]
                }
            }
        },
    )

    single_ids = {finding["rule_id"] for finding in build_google_findings(single_admin)}
    many_ids = {finding["rule_id"] for finding in build_google_findings(many_admins)}

    assert "google.super_admin_singleton" in single_ids
    assert "google.super_admin_sprawl" in many_ids


def test_google_stale_admin_login_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    evaluation_time = datetime(2026, 12, 1, 12, tzinfo=UTC)
    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        as_of=evaluation_time,
        collector_payloads={
            "google_directory": {
                "users": {
                    "value": [
                        {
                            "id": "admin-1",
                            "primaryEmail": "admin1@example.com",
                            "isAdmin": True,
                            "isEnforcedIn2Sv": True,
                            "lastLoginTime": "2020-01-01T00:00:00.000Z",
                        },
                        {
                            "id": "admin-2",
                            "primaryEmail": "admin2@example.com",
                            "isAdmin": True,
                            "isEnforcedIn2Sv": True,
                            "lastLoginTime": "2026-01-01T00:00:00.000Z",
                        },
                    ]
                }
            }
        },
    )

    (finding,) = [item for item in build_google_findings(normalized, now=evaluation_time) if item["rule_id"] == "google.admin_stale_login"]

    assert finding["severity"] == "medium"
    assert finding["affected_objects"] == ["admin1@example.com"]


def test_google_admin_2sv_not_enrolled_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "users": {
                    "value": [
                        {
                            "id": "admin-1",
                            "primaryEmail": "admin1@example.com",
                            "isAdmin": True,
                            "isEnrolledIn2Sv": False,
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.admin_2sv_not_enrolled")

    assert finding["severity"] == "high"
    assert finding["affected_objects"] == ["admin1@example.com"]


def test_google_active_user_2sv_not_enrolled_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_directory": {
                "users": {
                    "value": [
                        {
                            "id": "user-1",
                            "primaryEmail": "user@example.com",
                            "isAdmin": False,
                            "suspended": False,
                            "isEnrolledIn2Sv": False,
                        },
                        {
                            "id": "user-2",
                            "primaryEmail": "suspended@example.com",
                            "isAdmin": False,
                            "suspended": True,
                            "isEnrolledIn2Sv": False,
                        },
                        {
                            "id": "admin-1",
                            "primaryEmail": "admin@example.com",
                            "isAdmin": True,
                            "suspended": False,
                            "isEnrolledIn2Sv": False,
                        },
                    ]
                }
            }
        },
    )

    findings = [
        item
        for item in build_google_findings(normalized)
        if item["rule_id"] == "google.user_2sv_not_enrolled"
    ]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["affected_objects"] == ["user@example.com"]


def test_google_suspicious_login_activity_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_reports": {
                "loginActivities": {
                    "value": [
                        {
                            "id": {"uniqueQualifier": "login-1"},
                            "actor": {"email": "alice@example.com"},
                            "events": [{"name": "suspicious_login"}],
                        },
                        {
                            "id": {"uniqueQualifier": "login-2"},
                            "actor": {"email": "bob@example.com"},
                            "events": [{"name": "login_success"}],
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.login_suspicious_event"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["affected_objects"] == ["alice@example.com"]


def test_google_admin_privilege_activity_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_reports": {
                "adminActivities": {
                    "value": [
                        {
                            "id": {"uniqueQualifier": "admin-activity-1"},
                            "actor": {"email": "admin@example.com"},
                            "events": [{"name": "ASSIGN_ROLE"}],
                        },
                        {
                            "id": {"uniqueQualifier": "admin-activity-2"},
                            "actor": {"email": "admin@example.com"},
                            "events": [{"name": "UPDATE_USER"}],
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.admin_privilege_event"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "high"
    assert findings[0]["affected_objects"] == ["admin@example.com"]


def test_google_compromised_mobile_device_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_devices": {
                "mobileDevices": {
                    "value": [
                        {
                            "resourceId": "mobile-1",
                            "email": ["user@example.com"],
                            "model": "iPhone",
                            "os": "iOS",
                            "status": "APPROVED",
                            "compromisedStatus": "Compromised",
                        }
                    ]
                }
            }
        },
    )

    finding = next(item for item in build_google_findings(normalized) if item["rule_id"] == "google.mobile_device_compromised")

    assert finding["severity"] == "high"
    assert finding["affected_objects"] == ["mobile-1"]


def test_google_stale_mobile_device_sync_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    stale_sync = _utc_days_ago(365)
    fresh_sync = _utc_days_ago(1)
    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_devices": {
                "mobileDevices": {
                    "value": [
                        {
                            "resourceId": "mobile-1",
                            "email": ["user@example.com"],
                            "model": "Android",
                            "status": "APPROVED",
                            "lastSync": stale_sync,
                        },
                        {
                            "resourceId": "mobile-2",
                            "email": ["fresh@example.com"],
                            "model": "Android",
                            "status": "APPROVED",
                            "lastSync": fresh_sync,
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.mobile_device_stale_sync"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["affected_objects"] == ["mobile-1"]


def test_google_stale_chromeos_device_sync_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    stale_sync = _utc_days_ago(365)
    fresh_sync = _utc_days_ago(1)
    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_devices": {
                "chromeosDevices": {
                    "value": [
                        {
                            "deviceId": "chrome-1",
                            "serialNumber": "SER-1",
                            "annotatedUser": "student@example.com",
                            "status": "ACTIVE",
                            "lastSync": stale_sync,
                        },
                        {
                            "deviceId": "chrome-2",
                            "serialNumber": "SER-2",
                            "annotatedUser": "fresh@example.com",
                            "status": "ACTIVE",
                            "lastSync": fresh_sync,
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.chromeos_device_stale_sync"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["affected_objects"] == ["chrome-1"]


def test_google_disabled_chromeos_device_assignment_finding() -> None:
    from auditex.google_workspace.findings import build_google_findings
    from auditex.google_workspace.normalize import build_google_normalized_snapshot

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        domain="example.com",
        customer_id="C123",
        collector_payloads={
            "google_devices": {
                "chromeosDevices": {
                    "value": [
                        {
                            "deviceId": "chrome-1",
                            "serialNumber": "SER-1",
                            "annotatedUser": "student@example.com",
                            "status": "DEPROVISIONED",
                        },
                        {
                            "deviceId": "chrome-2",
                            "serialNumber": "SER-2",
                            "annotatedUser": "",
                            "status": "DEPROVISIONED",
                        },
                    ]
                }
            }
        },
    )

    findings = [item for item in build_google_findings(normalized) if item["rule_id"] == "google.chromeos_device_inactive_assignment"]

    assert len(findings) == 1
    assert findings[0]["severity"] == "medium"
    assert findings[0]["affected_objects"] == ["chrome-1"]


def test_google_preflight_checks_calendar_posture() -> None:
    from auditex.google_workspace.run import build_google_preflight_rows

    class _FakeClient:
        def list_calendar_resources(self, **_kwargs):
            return [{"resourceId": "room-1"}]

        def list_calendar_list(self, **_kwargs):
            # The Calendar API is enabled apart from the Directory API that lists the resources.
            exc = RuntimeError("HTTP 403")
            exc.status_code = 403
            exc.error_details = [{"reason": "accessNotConfigured"}]
            raise exc

    rows = build_google_preflight_rows(
        _FakeClient(),
        ["google_calendar_posture"],
        domain="example.com",
        top=1,
    )

    assert rows == [
        {
            "collector": "google_calendar_posture",
            "type": "google",
            "name": "calendarResources",
            "status": "ok",
            "item_count": 1,
            "duration_ms": rows[0]["duration_ms"],
            "error_class": None,
            "error": None,
            "authenticated_read": True,
        },
        {
            "collector": "google_calendar_posture",
            "type": "google",
            "name": "calendars",
            "status": "failed",
            "item_count": 0,
            "duration_ms": rows[1]["duration_ms"],
            "error_class": "api_not_enabled",
            "error": "HTTP 403",
        },
    ]


def test_google_rules_have_framework_mapping_floor() -> None:
    from auditex.google_workspace import findings as google_findings

    source = Path(google_findings.__file__).read_text(encoding="utf-8")
    emitted_ids = set(re.findall(r'rule_id="(google\.[a-z0-9_]+)"', source))
    catalogue = google_findings.google_rule_metadata()

    assert emitted_ids and emitted_ids <= catalogue.keys()
    assert len(catalogue) >= 64
    for rule_id, metadata in sorted(catalogue.items()):
        mapping = metadata.get("framework_mappings") or {}
        assert mapping.get("google_workspace_baseline"), f"{rule_id} missing Google baseline mapping"
        assert mapping.get("nist_800_53") or mapping.get("iso_27001"), f"{rule_id} missing NIST or ISO mapping"


def test_gmail_settings_masks_request_filter_query_and_exclude_other_owner_text() -> None:
    from auditex.google_workspace.client import GoogleWorkspaceClient
    from azure_tenant_audit.data_minimisation import (
        SEND_AS_TEXT_FIELDS,
        VACATION_TEXT_FIELDS,
    )

    calls: dict[str, dict] = {}

    class _Request:
        def __init__(self, name: str, kwargs: dict) -> None:
            calls[name] = kwargs

        def execute(self) -> dict:
            return {}

    class _Collection:
        def __init__(self, prefix: str) -> None:
            self.prefix = prefix

        def list(self, **kwargs):  # noqa: A003
            return _Request(self.prefix, kwargs)

    class _Settings:
        def getAutoForwarding(self, **kwargs):  # noqa: N802
            return _Request("autoForwarding", kwargs)

        def getImap(self, **kwargs):  # noqa: N802
            return _Request("imap", kwargs)

        def getPop(self, **kwargs):  # noqa: N802
            return _Request("pop", kwargs)

        def getVacation(self, **kwargs):  # noqa: N802
            return _Request("vacation", kwargs)

        def filters(self):
            return _Collection("filters")

        def sendAs(self):  # noqa: N802
            return _Collection("sendAs")

        def forwardingAddresses(self):  # noqa: N802
            return _Collection("forwardingAddresses")

        def delegates(self):
            return _Collection("delegates")

    class _Users:
        def settings(self):
            return _Settings()

    class _Service:
        def users(self):
            return _Users()

    client = GoogleWorkspaceClient(credentials=object())
    assert client._services is not None
    client._services[("gmail", "v1")] = _Service()
    client.get_gmail_settings_for_user("me")

    for name, excluded in (
        ("vacation", VACATION_TEXT_FIELDS),
        ("sendAs", SEND_AS_TEXT_FIELDS),
        ("filters", ("subject", "negatedQuery")),
    ):
        mask = calls[name].get("fields")
        assert mask, f"{name} must request a fields mask"
        for field in excluded:
            assert field not in mask, f"{name} mask names {field}"
    assert ",query," in calls["filters"]["fields"]

    from auditex.google_workspace.client import GMAIL_SEND_AS_FIELDS

    assert GMAIL_SEND_AS_FIELDS == (
        "sendAs(sendAsEmail,displayName,replyToAddress,isPrimary,isDefault,treatAsAlias,verificationStatus)"
    )
    for name in ("vacation", "sendAs", "filters"):
        assert "*" not in calls[name]["fields"]
    assert "isPrimary" in calls["sendAs"]["fields"] and "displayName" in calls["sendAs"]["fields"]


def test_r3_an_unreadable_mailbox_address_keeps_its_proven_settings_findings(tmp_path: Path) -> None:
    """R3: a replayed mailbox row whose address Google would never return (here a zero-width space) is a visible gap
    (collector issue, partial, exit 1), but its readable settings are still evaluated under the placeholder object:
    the forwarding filter stays high and POP stays medium (DEC-114, a proven finding is never softened)."""
    from auditex.google_workspace.run import run_google_offline

    mailbox = {
        "userEmail": "fwd​@example.com",
        "filters": [{"id": "f1", "action": {"forward": "drop@outside.example"}}],
        "pop": {"accessWindow": "allMail"},
        "imap": {"enabled": False},
    }
    sample = _sample_payload()
    sample["google_gmail_settings"] = {"mailboxSettings": {"value": [mailbox]}}
    sample_path = tmp_path / "google-sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    rc = run_google_offline(sample_path=sample_path, out=tmp_path, tenant_name="Example", run_name="r3",
                            domain="example.com", customer_id=None)
    run_dir = tmp_path / "Example-r3"
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    findings = json.loads((run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))
    assert (rc, manifest["overall_status"]) == (1, "partial")
    assert validation["valid"] is True, validation["issues"]
    by_rule = {item["rule_id"]: item for item in findings}
    assert by_rule["google.gmail_filter_external_forwarding"]["severity"] == "high"
    assert by_rule["google.gmail_pop_enabled"]["severity"] == "medium"
    assert "google.gmail_imap_enabled" not in by_rule
    assert re.search(r"redacted:mailbox:unreadable-[0-9a-f]{12}", json.dumps(by_rule["google.gmail_pop_enabled"]))
    issue = by_rule["google.collector_issue"]
    assert issue["severity"] == "medium"
    assert "no readable mailbox" in json.dumps(issue["returned_value"])
    text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in run_dir.rglob("*") if path.is_file())
    assert "fwd​@example.com" not in text


def _r3_replay(tmp_path: Path, rows: list[dict[str, object]], name: str = "r3") -> tuple[int, Path]:
    from auditex.google_workspace.run import run_google_offline

    sample = _sample_payload()
    sample["google_gmail_settings"] = {"mailboxSettings": {"value": rows}}
    sample_path = tmp_path / f"{name}-sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    rc = run_google_offline(sample_path=sample_path, out=tmp_path, tenant_name="Example", run_name=name,
                            domain="example.com", customer_id=None)
    return rc, tmp_path / f"Example-{name}"


def _r3_findings(run_dir: Path) -> list[dict[str, object]]:
    return json.loads((run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))


def _r3_assert_partial_valid(rc: int, run_dir: Path) -> None:
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert (rc, manifest["overall_status"]) == (1, "partial")
    assert validation["valid"] is True, validation["issues"]


def test_r3b_a_row_with_no_user_email_keeps_its_proven_findings(tmp_path: Path) -> None:
    """R3 repair: a row with ``userEmail`` omitted names no readable mailbox exactly like a blank one; its forwarding
    filter stays high under the placeholder and the missing address stays a visible gap."""
    rc, run_dir = _r3_replay(tmp_path, [{"filters": [{"id": "f1", "action": {"forward": "drop@outside.example"}}]}])
    _r3_assert_partial_valid(rc, run_dir)
    by_rule = {item["rule_id"]: item for item in _r3_findings(run_dir)}
    assert by_rule["google.gmail_filter_external_forwarding"]["severity"] == "high"
    assert "no readable mailbox" in json.dumps(by_rule["google.collector_issue"]["returned_value"])


def test_r3b_unreadable_placeholders_follow_row_content_not_row_order(tmp_path: Path) -> None:
    """R3 repair: placeholder records are named by their content, so reversing two unreadable rows changes no record
    key and no finding id (compare and drift see no change). Two identical unreadable rows still stay two records."""
    forward = {"userEmail": "a​@example.com", "filters": [{"id": "f1", "action": {"forward": "drop@outside.example"}}]}
    pop = {"userEmail": "b\u0000@example.com", "pop": {"accessWindow": "allMail"}}

    def ids(rows: list[dict[str, object]], name: str) -> tuple[dict[str, str], list[str]]:
        rc, run_dir = _r3_replay(tmp_path, rows, name)
        _r3_assert_partial_valid(rc, run_dir)
        found = {str(item["rule_id"]): str(item["id"]) for item in _r3_findings(run_dir)
                 if item["rule_id"] in {"google.gmail_filter_external_forwarding", "google.gmail_pop_enabled"}}
        records = json.loads((run_dir / "normalized" / "google_mailbox_settings.json").read_text(encoding="utf-8"))
        records = records if isinstance(records, list) else records["records"]
        return found, sorted(str(row["key"]) for row in records)

    first, keys_first = ids([forward, pop], "order-a")
    second, keys_second = ids([pop, forward], "order-b")
    assert len(first) == 2
    assert first == second
    assert keys_first == keys_second
    _, twins = ids([pop, dict(pop)], "twins")
    assert len(twins) == len(set(twins)) == 2

@pytest.mark.parametrize("address", ["", "admin@example.com"])
@pytest.mark.parametrize("malformed", [
    {"skippedSettings": 1},
    {"skippedSettings": "delegates"},
    {"filters": True},
    {"forwardingAddresses": True},
    {"sendAs": 5},
    {"delegates": "x"},
    {"pop": ["allMail"]},
    {"autoForwarding": True},
    {"vacation": 1},
    {"pop_error": "broken"},
])
def test_r3b_malformed_sibling_settings_are_reported_never_a_crash(
    tmp_path: Path, address: str, malformed: dict[str, object]
) -> None:
    """R3 repair: a setting in the wrong shape beside a readable IMAP block is reported as a malformed read (a
    visible gap, partial, exit 1) and ignored; the run never crashes and the proven IMAP finding stays."""
    rc, run_dir = _r3_replay(tmp_path, [{"userEmail": address, "imap": {"enabled": True}, **malformed}])
    _r3_assert_partial_valid(rc, run_dir)
    findings = _r3_findings(run_dir)
    by_rule = {item["rule_id"]: item for item in findings}
    assert by_rule["google.gmail_imap_enabled"]["severity"] == "medium"
    assert any(item["rule_id"] == "google.collector_issue" for item in findings)
    coverage = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    coverage = coverage if isinstance(coverage, list) else coverage.get("coverage", coverage.get("rows", []))
    mailbox = [item for item in coverage if str(item.get("name", "")).startswith("mailboxSettings:")]
    assert len(mailbox) == 1 and mailbox[0]["status"] == "partial"
    assert "malformed" in str(mailbox[0]["error"]), mailbox[0]

@pytest.mark.parametrize("address", ["", "admin@example.com"])
def test_r3b_an_error_only_row_is_a_failed_read_not_settings_evaluated(tmp_path: Path, address: str) -> None:
    """R3 repair: a row that returned no setting at all (only a read error) is a failed read with nothing counted,
    never a partial read whose settings were evaluated."""
    from auditex.google_workspace.client import gmail_settings_status

    row = {"userEmail": address, "imap_error": {"error_class": "client_error", "error": "Unavailable."}}
    status, _, error = gmail_settings_status(row)
    assert status == "failed"
    assert "evaluated" not in str(error)
    rc, run_dir = _r3_replay(tmp_path, [row])
    coverage = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    coverage = coverage if isinstance(coverage, list) else coverage.get("coverage", coverage.get("rows", []))
    mailbox = [item for item in coverage if str(item.get("name", "")).startswith("mailboxSettings:")]
    assert [(item["status"], item["item_count"]) for item in mailbox] == [("failed", 0)]


@pytest.mark.parametrize("address", ["", "admin@example.com"])
@pytest.mark.parametrize("pop_error", ["broken", {"error_class": "client_error", "error": "Unavailable."}])
def test_rel213_unobserved_gmail_settings_never_become_findings(
    tmp_path: Path, address: str, pop_error: object
) -> None:
    """2.1.3 review finding 4: a POP block beside a failed or malformed POP read, and a forwarding filter whose read
    ``skippedSettings`` names, were not observed. They raise no finding; the readable IMAP block still does and the
    mailbox stays a visible partial read."""
    row = {
        "userEmail": address,
        "imap": {"enabled": True},
        "pop": {"accessWindow": "allMail"},
        "pop_error": pop_error,
        "filters": [{"id": "f1", "action": {"forward": "drop@outside.example"}}],
        "skippedSettings": ["filters"],
    }
    rc, run_dir = _r3_replay(tmp_path, [row])
    _r3_assert_partial_valid(rc, run_dir)
    gmail_rules = sorted(str(item["rule_id"]) for item in _r3_findings(run_dir)
                         if str(item["rule_id"]).startswith("google.gmail_"))
    assert gmail_rules == ["google.gmail_imap_enabled"]
    records = json.loads((run_dir / "normalized" / "google_mailbox_settings.json").read_text(encoding="utf-8"))
    records = records if isinstance(records, list) else records["records"]
    assert [(record.get("pop"), record.get("filters"), record["imap"]) for record in records] == [
        (None, None, {"enabled": True})]
    coverage = json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))
    coverage = coverage if isinstance(coverage, list) else coverage.get("coverage", coverage.get("rows", []))
    mailbox = [item for item in coverage if str(item.get("name", "")).startswith("mailboxSettings:")]
    assert [item["status"] for item in mailbox] == ["partial"]
