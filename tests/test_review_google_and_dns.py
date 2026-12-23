"""Google Workspace sign-in, evidence markers and value rules, and the DNS record checks: synthetic data only."""
from __future__ import annotations

import json
import os
import types
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from auditex.google_workspace import auth as google_auth
from auditex.google_workspace import run as google_run
from auditex.google_workspace.breach_rules import (
    gmail_security_sender_coverage,
    super_admin_coverage,
)
from auditex.google_workspace.client import CollectedRows
from auditex.google_workspace.collectors import (
    GoogleCalendarPostureCollector,
    GoogleDirectoryCollector,
    GoogleGmailSettingsCollector,
    mark_incomplete_sections,
)
from auditex.google_workspace.findings import build_google_findings
from auditex.google_workspace.scuba_projection import _dkim_text
from azure_tenant_audit import dns_lookup
from azure_tenant_audit.breach.report import build_breach_sweep
from azure_tenant_audit.collection_gaps import (
    bounded_sample_gap,
    bounded_sample_records,
)
from azure_tenant_audit.guarded_io import UnsafeRunFileError
from azure_tenant_audit.offline_replay import replay_coverage_rows
from azure_tenant_audit.value_rules import gws

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly"
GMAIL_RULE = "google.breach_filter_trashes_security_sender"
SUPER_ADMIN_RULE = "google.breach_super_admin_recent"


# ---- one token cache, two OAuth clients ----------------------------------------------------------------------------


def _oauth_credentials(client_id: str) -> Any:
    from datetime import timedelta

    from google.auth import _helpers
    from google.oauth2.credentials import Credentials

    return Credentials(token=f"tok-SYNTHETIC-{client_id}", refresh_token="tok-SYNTHETIC-refresh",
                       token_uri="https://oauth2.googleapis.com/token", client_id=client_id,
                       client_secret="tok-SYNTHETIC-secret", scopes=[SCOPE], granted_scopes=[SCOPE],
                       expiry=_helpers.utcnow() + timedelta(hours=1))


def _oauth_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[list[str], Any]:
    """The client IDs that consented, in order, and a sign-in configuration for a client; no token endpoint answers."""
    pytest.importorskip("google_auth_oauthlib")
    from google.auth.exceptions import TransportError
    from google.oauth2.credentials import Credentials
    from google_auth_oauthlib.flow import InstalledAppFlow

    def _offline(_self: Any, _request: Any) -> None:  # the token endpoint is never called
        raise TransportError("connection refused")

    monkeypatch.setattr(Credentials, "refresh", _offline)
    consents: list[str] = []

    def _flow(_cls: Any, path: str, _scopes: list[str]) -> Any:
        client_id = json.loads(Path(path).read_text(encoding="utf-8"))["installed"]["client_id"]
        consents.append(client_id)
        return types.SimpleNamespace(run_local_server=lambda port=0: _oauth_credentials(client_id))

    monkeypatch.setattr(InstalledAppFlow, "from_client_secrets_file", classmethod(_flow))
    monkeypatch.setattr(google_auth, "ownership_enforced", lambda _path: True)

    def _config(client_id: str, domain: str | None = None) -> google_auth.GoogleAuthConfig:
        client_file = tmp_path / f"{client_id}.json"
        client_file.write_text(json.dumps({"installed": {"client_id": client_id}}), encoding="utf-8")
        return google_auth.GoogleAuthConfig(auth_mode="oauth", scopes=(SCOPE,), oauth_client=client_file,
                                            token_cache=tmp_path / "cache" / "token.json", workspace_domain=domain)

    (tmp_path / "cache").mkdir(mode=0o700)
    return consents, _config


def test_a_token_cache_of_another_oauth_client_is_never_used_or_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    consents, _config = _oauth_flow(tmp_path, monkeypatch)
    info = {**json.loads(_oauth_credentials("client-a").to_json()), google_auth.VERIFIED_SCOPES_KEY: [SCOPE]}
    cache = tmp_path / "cache" / "token.json"
    cache.write_text(json.dumps(info), encoding="utf-8")
    os.chmod(cache, 0o600)

    assert google_auth.build_google_credentials(_config("client-a")).client_id == "client-a"
    assert consents == []
    before = cache.read_bytes()
    assert google_auth.build_google_credentials(_config("client-b")).client_id == "client-b"
    assert consents == ["client-b"]
    assert cache.read_bytes() == before and google_auth.OTHER_CLIENT_CACHE_MESSAGE in caplog.text


def test_a_token_cache_is_used_only_for_the_domain_it_was_signed_in_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    consents, _config = _oauth_flow(tmp_path, monkeypatch)
    cache = tmp_path / "cache" / "token.json"

    # A sign-in without --domain names no customer, so the first run with one signs in again and replaces it.
    google_auth.build_google_credentials(_config("client-a"))
    google_auth.build_google_credentials(_config("client-a", "one.example"))
    assert len(consents) == 2
    google_auth.build_google_credentials(_config("client-a", "one.example"))
    assert len(consents) == 2
    before = cache.read_bytes()
    google_auth.build_google_credentials(_config("client-a", "two.example"))
    assert len(consents) == 3
    assert cache.read_bytes() == before and google_auth.OTHER_CLIENT_CACHE_MESSAGE in caplog.text

    # The Directory showed that the sign-in belongs to another Workspace: the next run signs in again.
    google_auth.forget_cached_workspace(_config("client-a", "two.example"))
    assert cache.read_bytes() == before
    google_auth.forget_cached_workspace(_config("client-a", "one.example"))
    google_auth.build_google_credentials(_config("client-a", "one.example"))
    assert len(consents) == 4


@pytest.mark.parametrize(("other", "ours", "kept"), [
    (("client-a", "two.example"), ("client-a", "one.example"), True),
    (("client-b", "two.example"), ("client-a", None), True),
    (("client-a", "two.example"), ("client-a", None), True),
    (("client-a", "one.example"), ("client-a", "one.example"), False),
    (("client-a", None), ("client-a", "one.example"), False),
])
def test_a_sign_in_saved_while_the_browser_is_open_is_never_replaced_by_another_customer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    other: tuple[str, str | None], ours: tuple[str, str | None], kept: bool,
) -> None:
    from google_auth_oauthlib.flow import InstalledAppFlow

    _consents, _config = _oauth_flow(tmp_path, monkeypatch)
    cache = tmp_path / "cache" / "token.json"
    build, saved = InstalledAppFlow.from_client_secrets_file, []

    def _flow(_cls: Any, *args: Any) -> Any:
        flow = build(*args)
        if not saved:  # this run is at the consent: the other one starts and finishes meanwhile
            saved.append(None)
            google_auth.build_google_credentials(_config(*other))
            saved.append(cache.read_bytes())
        return flow

    monkeypatch.setattr(InstalledAppFlow, "from_client_secrets_file", classmethod(_flow))
    assert google_auth.build_google_credentials(_config(*ours)).client_id == ours[0]
    now = json.loads(cache.read_text(encoding="utf-8"))
    owner = other if kept else ours
    assert (now["client_id"], now.get(google_auth.WORKSPACE_DOMAIN_KEY)) == owner
    assert cache.read_bytes() == saved[1] or not kept
    assert (google_auth.OTHER_CLIENT_CACHE_MESSAGE in caplog.text) is kept


# ---- the signed-in Workspace, the run name and the collector names, before any collection ---------------------------


class _Directory:
    tenant_domain_read = True

    def __init__(self, domain: str = "example.com") -> None:
        self.domain = domain
        self.users = [{"id": "u1", "primaryEmail": "admin@example.com", "orgUnitPath": "/", "isAdmin": True, "isDelegatedAdmin": False}]
        self.reads: list[str] = []

    def list_directory(self, resource: str, **_kwargs: Any) -> list[dict[str, Any]]:
        self.reads.append(resource)
        if resource == "domains":
            return CollectedRows([{"domainName": self.domain, "isPrimary": True, "verified": True}])
        if resource == "users":
            return CollectedRows(self.users)
        return CollectedRows([])


def _run_config(tmp_path: Path, **fields: Any) -> google_run.GoogleRunConfig:
    return google_run.GoogleRunConfig(**{
        "tenant_name": "Example", "out": tmp_path / "out", "run_name": "one", "domain": "example.com",
        "customer_id": "my_customer", "subject": "admin@example.com", "service_account_key": tmp_path / "key.json",
        "collectors": "google_directory", **fields})


@pytest.fixture
def directory(monkeypatch: pytest.MonkeyPatch) -> _Directory:
    client = _Directory()
    monkeypatch.setattr(google_run, "REGISTRY", {"google_directory": GoogleDirectoryCollector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: client)
    return client


def test_a_run_against_another_workspace_collects_and_writes_nothing(
    tmp_path: Path, directory: _Directory, capsys: pytest.CaptureFixture[str]
) -> None:
    directory.domain = "example.net"
    assert google_run.run_google_live(_run_config(tmp_path)) == 2
    assert json.loads(capsys.readouterr().err)["error"] == "workspace_domain_mismatch"
    assert directory.reads == ["domains"]
    assert not (tmp_path / "out" / "Example-one").exists()


def test_an_output_folder_that_cannot_be_used_stops_the_run_before_sign_in(
    tmp_path: Path, directory: _Directory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: pytest.fail("signed in"))
    (tmp_path / "out").write_text("a file, not a folder", encoding="utf-8")
    with pytest.raises(UnsafeRunFileError):
        google_run.run_google_live(_run_config(tmp_path))
    assert directory.reads == []


def test_an_interrupted_run_keeps_what_was_read_and_says_that_it_is_partial(
    tmp_path: Path, directory: _Directory, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class _Stopped:
        required_scopes: tuple[str, ...] = ()

        def __init__(self, name: str) -> None:
            self.name = name

        def run(self, _context: dict[str, Any]) -> Any:
            if self.name == "google_groups_settings":
                pytest.fail("a collector ran after the interrupt")
            raise KeyboardInterrupt

    names = ["google_directory", "google_devices", "google_groups_settings"]
    monkeypatch.setattr(google_run, "REGISTRY", {
        "google_directory": GoogleDirectoryCollector(), **{name: _Stopped(name) for name in names[1:]}})
    assert google_run.run_google_live(_run_config(tmp_path, collectors=",".join(names))) == 1

    run = tmp_path / "out" / "Example-one"
    assert json.loads((run / "validation.json").read_text(encoding="utf-8"))["valid"] is True
    assert (run / "raw" / "google_directory.json").is_file()
    collectors = json.loads((run / "summary.json").read_text(encoding="utf-8"))["collectors"]
    assert [(row["name"], row["status"]) for row in collectors] == list(zip(names, ("ok", "failed", "failed"), strict=True))
    blockers = json.loads((run / "blockers" / "blockers.json").read_text(encoding="utf-8"))
    assert '"interrupted"' in json.dumps(blockers)
    printed = capsys.readouterr().err
    assert "[1/3] google_directory: ok" in printed
    assert f"Partial: 2 coverage gap(s). Output in {run}" in printed


def test_a_complete_run_ends_with_its_outcome_folder_and_report_command(
    tmp_path: Path, directory: _Directory, capsys: pytest.CaptureFixture[str]
) -> None:
    assert google_run.run_google_live(_run_config(tmp_path)) == 0
    run = tmp_path / "out" / "Example-one"
    printed = capsys.readouterr().err
    assert f"Complete. Output in {run}" in printed and f"auditex report render {run}" in printed


def test_the_workspace_state_keeps_matched_mismatch_and_unverified_apart() -> None:
    client = _Directory()
    assert google_run.workspace_domain_state(client, "Example.COM.") == "matched"
    assert google_run.workspace_domain_state(client, "example.org") == "mismatch"
    assert google_run.workspace_domain_state(client, None) == "not_requested"
    client.tenant_domain_read = False
    assert google_run.workspace_domain_state(client, "example.org") == "unverified"


def test_an_oauth_sign_in_is_checked_against_the_domain_or_the_run_says_that_it_was_not(
    tmp_path: Path, directory: _Directory, caplog: pytest.LogCaptureFixture
) -> None:
    def _context(name: str) -> dict[str, Any]:
        return json.loads((tmp_path / "out" / f"Example-{name}" / "auth-context.json").read_text(encoding="utf-8"))

    google_run.run_google_live(_run_config(tmp_path, auth="oauth"))
    assert _context("one")["workspace_identity"] == "matched"
    assert google_run.WORKSPACE_UNCHECKED_MESSAGE not in caplog.text
    google_run.run_google_live(_run_config(tmp_path, auth="oauth", domain=None, run_name="two"))
    assert _context("two")["workspace_identity"] == "not_requested"
    assert google_run.WORKSPACE_UNCHECKED_MESSAGE in caplog.text


def test_an_oauth_run_does_not_record_a_subject_it_never_used(tmp_path: Path) -> None:
    assert google_run._auth_config(_run_config(tmp_path, auth="oauth"), ["google_directory"]).subject is None
    delegated = google_run._auth_config(_run_config(tmp_path, auth="domain-delegation"), ["google_directory"])
    assert delegated.subject == "admin@example.com"


@pytest.mark.parametrize("entry", ["run_google_live", "run_google_probe"])
def test_a_used_run_name_is_refused_before_sign_in(
    tmp_path: Path, directory: _Directory, monkeypatch: pytest.MonkeyPatch, entry: str
) -> None:
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: pytest.fail("signed in"))
    earlier = tmp_path / "out" / "Example-one"
    earlier.mkdir(parents=True)
    (earlier / "manifest.json").write_text("earlier run", encoding="utf-8")
    assert getattr(google_run, entry)(_run_config(tmp_path)) == 2
    assert [path.name for path in earlier.iterdir()] == ["manifest.json"]
    assert (earlier / "manifest.json").read_text(encoding="utf-8") == "earlier run"


def test_an_empty_run_name_is_a_dated_run_and_never_reads_as_used(tmp_path: Path) -> None:
    (tmp_path / "out" / "Example-").mkdir(parents=True)
    for name in ("", None):
        assert google_run._run_folder_free(_run_config(tmp_path, run_name=name), google_run.CustomerIds()) is True


@pytest.mark.parametrize("entry", ["run_google_live", "run_google_probe"])
@pytest.mark.parametrize("fields", [
    {"collectors": "google_directory,google_driv_posture"},
    {"exclude": "google_driv_posture"},
    {"collectors": None, "collector_preset": "no-such-preset"},
    {"exclude": "google_directory"},
])
def test_a_misspelt_or_empty_collector_selection_is_refused_before_sign_in(
    tmp_path: Path, directory: _Directory, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    entry: str, fields: dict[str, Any],
) -> None:
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: pytest.fail("signed in"))
    assert getattr(google_run, entry)(_run_config(tmp_path, **fields)) == 2
    assert json.loads(capsys.readouterr().err)["error"] == "invalid_collector_selection"
    assert not (tmp_path / "out" / "Example-one").exists()


# ---- DNS records ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("records", "compliant"), [
    (["v=spf1 -all"], True),
    (["v=spf1 -all", "v=spf1 include:example.net -all"], False),
    (["v=spf1 -all", "V=SPF1 -all"], False),
    (["v=spf1 -all", "v=spf10 -all"], True),
])
def test_more_than_one_spf_record_is_not_compliant(records: list[str], compliant: bool) -> None:
    resolver = types.SimpleNamespace(query=lambda _name, _type: list(records))
    assert dns_lookup.scuba_spf_record("example.com", resolver)["compliant"] is compliant


@pytest.mark.parametrize(("record", "verdict"), [
    ("v=DKIM1; k=rsa; p=QUJD", "met"),
    ("v=DKIM1; k=rsa; p=", "not_met"),
    ("v=DKIM1; k=rsa", "not_met"),
    ("v=DKIM1; p=QUJD; p=QUJD", "not_met"),
])
def test_a_revoked_dkim_key_does_not_meet_the_policy_before_or_after_the_projection(record: str, verdict: str) -> None:
    for text in (record, _dkim_text(record)):
        domain = {"domain": "example.com", "alias": False, "resolver_error": False,
                  "spf": {"records": ["v=spf1 -all"]},
                  "dkim": {"selectors": {"google": [text], "selector1": [], "selector2": []}},
                  "dmarc": {"query_name": "_dmarc.example.com", "inherited": False, "records": []}}
        assert gws.assess("GWS.GMAIL.2.1v1", {"gws_dns": {"complete": True, "domains": [domain]}})["verdict"] == verdict


# ---- organisational units nested more than one level deep ------------------------------------------------------------


def _policy(unit: str, section: str, value: dict[str, Any]) -> dict[str, Any]:
    return {"unit": unit, "unit_kind": "org_unit", "section": section, "sort_order": 1, "value": value}


def _nested(*policies: dict[str, Any]) -> dict[str, Any]:
    return {
        "gws_tenant": {"as_of": "2026-11-25T12:00:00Z", "top_unit": "ou:root", "complete": True,
                       "org_units": {"ou:root": None, "ou:a": "ou:root", "ou:b": "ou:a"}},
        "gws_policies": {"complete": True, "policies": list(policies)},
    }


def _drive(unit: str, state: str) -> dict[str, Any]:
    return _policy(unit, "drive_and_docs_service_status", {"serviceState": state})


def _sharing(unit: str, **value: Any) -> dict[str, Any]:
    return _policy(unit, "drive_and_docs_external_sharing", value)


@pytest.mark.parametrize(("policies", "verdict"), [
    # The parent turns the service on, and the child's own bad value is judged under it.
    ([_drive("ou:root", "DISABLED"), _sharing("ou:root", externalSharingMode="DISALLOWED"), _drive("ou:a", "ENABLED"),
      _sharing("ou:b", externalSharingMode="ALLOWED")], "not_met"),
    # The parent has the service off, and the child that turns it on inherits the parent's bad value.
    ([_drive("ou:root", "ENABLED"), _sharing("ou:root", externalSharingMode="DISALLOWED"), _drive("ou:a", "DISABLED"),
      _sharing("ou:a", externalSharingMode="ALLOWED"), _drive("ou:b", "ENABLED")], "not_met"),
    # The parent turns the service off, so the child's bad value applies to nobody.
    ([_drive("ou:root", "ENABLED"), _sharing("ou:root", externalSharingMode="DISALLOWED"), _drive("ou:a", "DISABLED"),
      _sharing("ou:b", externalSharingMode="ALLOWED")], "met"),
])
def test_a_nested_unit_takes_the_service_state_and_the_value_of_its_nearest_parent(
    policies: list[dict[str, Any]], verdict: str
) -> None:
    assert gws.assess("GWS.DRIVEDOCS.1.1v1", _nested(*policies))["verdict"] == verdict


def test_a_mode_dependent_rule_reads_the_values_of_the_nearest_parent() -> None:
    sections = _nested(
        _drive("ou:root", "ENABLED"),
        _sharing("ou:root", externalSharingMode="ALLOWED", allowNonGoogleInvites=False),
        _drive("ou:a", "DISABLED"), _sharing("ou:a", externalSharingMode="ALLOWED", allowNonGoogleInvites=True),
        _drive("ou:b", "ENABLED"),
    )
    assert gws.assess("GWS.DRIVEDOCS.1.4v1", sections)["verdict"] == "not_met"


def test_a_list_rule_reads_the_section_of_the_nearest_parent() -> None:
    def _override(unit: str, enabled: bool) -> list[dict[str, Any]]:
        return [
            _policy(unit, "gmail_rule_states", {"ruleStates": [
                {"ruleId": "o1", "enabled": enabled}, {"ruleId": "l1", "enabled": True}]}),
            _policy(unit, "gmail_spam_override_lists", {"spamOverride": [{
                "ruleId": "o1", "bypassSelectedSenders": True, "bypassSenderAllowlist": ["l1"]}]}),
        ]

    sections = _nested(
        _policy("ou:root", "gmail_service_status", {"serviceState": "ENABLED"}),
        _policy("ou:root", "gmail_email_address_lists", {"emailAddressList": [
            {"id": "l1", "entry_count": 2, "domain_entry_count": 1}]}),
        *_override("ou:root", False), *_override("ou:a", True),
        _policy("ou:a", "gmail_service_status", {"serviceState": "DISABLED"}),
        _policy("ou:b", "gmail_service_status", {"serviceState": "ENABLED"}),
    )
    assert gws.assess("GWS.GMAIL.18.1v1", sections)["verdict"] == "not_met"


# ---- breach signals --------------------------------------------------------------------------------------------------


def _section(*records: dict[str, Any]) -> dict[str, Any]:
    return {"records": list(records)}


def test_unread_inactive_mailboxes_make_the_security_sender_check_partial() -> None:
    read = {"google_mailbox_settings": _section({"id": "m1", "user_email": "ada@example.com", "filters": []})}
    inactive = _section({"primary_email": "ada@example.com"}, {"primary_email": "bo@example.com", "suspended": True},
                        {"primary_email": "cy@example.com", "archived": True})
    partial = ({}, {GMAIL_RULE: "inactive_mailboxes_not_read:2"})
    live = {"snapshot": {"mailbox_settings_skipped_suspended": 2}}
    assert gmail_security_sender_coverage({**live, **read}, now=NOW, window_days=30) == partial
    assert gmail_security_sender_coverage(live, now=NOW, window_days=30) == partial  # no active mailbox at all
    # A replay has no count of its own.
    assert gmail_security_sender_coverage({**read, "google_users": inactive}, now=NOW, window_days=30) == partial
    assert gmail_security_sender_coverage(read, now=NOW, window_days=30) == ({}, {})


@pytest.mark.parametrize(("target", "partial"), [
    ("ADA@example.com", False),
    ("renamed@example.com", True),
    ("demoted@example.com", True),
    ("deleted@example.com", True),
])
def test_a_super_admin_grant_for_an_account_that_is_no_longer_one_is_never_clear(target: str, partial: bool) -> None:
    old = "2020-01-01T00:00:00.000Z"
    snapshot = {
        "google_users": _section(
            {"primary_email": "ada@example.com", "is_admin": True, "creation_time": old},
            {"primary_email": "new-name@example.com", "is_admin": True, "creation_time": old},
            {"primary_email": "demoted@example.com", "is_admin": False, "creation_time": old}),
        "google_breach_events": _section(
            {"event": "GRANT_ADMIN_PRIVILEGE", "user_email": target, "event_time": "2026-11-27T09:00:00Z"}),
    }
    expected = {SUPER_ADMIN_RULE: "grant_target_not_current_admin"} if partial else {}
    assert super_admin_coverage(snapshot, now=NOW, window_days=30) == ({}, expected)
    snapshot["google_breach_events"]["records"][0]["event_time"] = "2026-06-01T00:00:00Z"
    assert super_admin_coverage(snapshot, now=NOW, window_days=30) == ({}, {})


@pytest.mark.parametrize("flag", [{}, {"is_admin": None}, {"is_admin": "false"}])
def test_a_user_row_that_does_not_say_whether_it_is_an_admin_leaves_the_signal_not_assessed(flag: dict[str, Any]) -> None:
    snapshot = {"google_users": _section({"primary_email": "ada@example.com", **flag})}
    assert super_admin_coverage(snapshot, now=NOW, window_days=30) == ({SUPER_ADMIN_RULE: "admin_flag_unreadable"}, {})


def _signal(snapshot: dict[str, Any], signal: str, *findings: dict[str, Any]) -> dict[str, Any]:
    ledger = [{"collector": name, "coverage_status": "complete"}
              for name in ("google_directory", "google_gmail_settings", "google_breach_events")]
    block = build_breach_sweep(provider="gws", findings=list(findings), normalized_snapshot=snapshot, coverage_ledger=ledger,
                               window_days=30, now=NOW)
    return next(row for row in block["signals"] if row["id"] == signal)


def test_the_report_points_to_a_grant_for_an_account_that_is_no_longer_a_super_admin() -> None:
    grant = {"kind": "google_breach_event", "event": "GRANT_ADMIN_PRIVILEGE", "event_time": "2026-11-27T09:00:00Z"}
    snapshot = {
        "google_users": _section({"primary_email": "ada@example.com", "is_admin": True, "creation_time": "2020-01-01T00:00:00Z"}),
        "google_breach_events": _section(
            {**grant, "user_email": "ada@example.com"}, {**grant, "user_email": "gone@example.com"},
            {"kind": "google_breach_events_read_state", "complete": True, "removal_stream_complete": True,
             "window_start": "2026-06-01T00:00:00Z", "window_end": NOW.isoformat()}),
    }
    row = _signal(snapshot, "gws.super_admin")
    assert (row["status"], row["reason"]) == ("partial", "grant_target_not_current_admin")
    [entry] = row["context_rows"]
    assert (entry["artifact_path"], entry["json_pointer"]) == ("normalized/google_breach_events.json", "/records/1")
    assert "2026-11-27T09:00:00Z" in entry["message"] and "gone@example.com" not in entry["message"]


@pytest.mark.parametrize("forward", [
    {"filters": [{"id": "f1", "criteria": {}, "action": {"forward": "out@example.net"}}]},
    {"auto_forwarding": {"enabled": True, "emailAddress": "out@example.net"}},
])
def test_forwarding_nobody_could_judge_is_never_clear(forward: dict[str, Any]) -> None:
    signal = "gws.gmail_forwarding_filter"
    mailbox = {"id": "m1", "user_email": "ada@example.com", "filters": [], **forward}
    unknown = {"google_mailbox_settings": _section(mailbox),
               "snapshot": {"internal_domains": [], "internal_domains_status": "unknown"}}
    assert not [row for row in build_google_findings(unknown, now=NOW) if row["category"] == "mail"]
    row = _signal(unknown, signal)
    assert (row["status"], row["reason"]) == ("not_assessed", "internal_domains_unknown")
    known = {**unknown, "snapshot": {"internal_domains": ["example.net"], "internal_domains_status": "known"}}
    assert _signal(known, signal)["status"] == "clear"
    # No mailbox forwards anything, so the domains do not matter.
    quiet = {**unknown, "google_mailbox_settings": _section({"id": "m1", "user_email": "ada@example.com", "filters": []})}
    assert _signal(quiet, signal)["status"] == "clear"


def test_both_gmail_signals_name_mailboxes_that_were_not_read() -> None:
    read = {"google_mailbox_settings": _section({"id": "m1", "user_email": "ada@example.com", "filters": []})}
    skipped = {**read, "google_users": _section({"primary_email": "ada@example.com"},
                                                {"primary_email": "bo@example.com", "suspended": True})}
    for signal in ("gws.gmail_forwarding_filter", "gws.filter_trashes_security_sender"):
        assert _signal(read, signal)["status"] == "clear"
        row = _signal(skipped, signal)
        assert (row["status"], row["reason"]) == ("partial", "inactive_mailboxes_not_read:1")
        row = _signal({}, signal)
        assert (row["status"], row["reason"]) == ("not_assessed", "no_mailbox_read")


# ---- an empty users list is not an empty tenant ----------------------------------------------------------------------


@pytest.mark.parametrize("collector", [GoogleDirectoryCollector, GoogleGmailSettingsCollector])
def test_an_empty_users_list_is_a_failed_read(collector: type) -> None:
    client = _Directory()
    client.users = []
    result = collector().run({"client": client})
    [row] = [row for row in result.coverage if row["name"] == "users"]
    assert (result.status, row["status"], row["error_class"]) == ("partial", "failed", "malformed_response")


def test_a_replay_with_an_empty_users_list_is_not_complete(tmp_path: Path) -> None:
    sample = tmp_path / "sample.json"
    for name, users, code in (("empty", [], 1), ("one", [{"id": "u1", "primaryEmail": "ada@example.com", "isAdmin": True}], 0)):
        sample.write_text(json.dumps({"google_directory": {"users": {"value": users}}}), encoding="utf-8")
        assert google_run.run_google_offline(sample_path=sample, out=tmp_path / "out", tenant_name="Example", run_name=name,
                                             domain="example.com", customer_id=None) == code
    ledger = json.loads((tmp_path / "out/Example-empty/normalized/coverage_ledger.json").read_text(encoding="utf-8"))
    [row] = [row for row in ledger["records"] if row["collector"] == "google_directory"]
    assert row["coverage_status"] == "partial_success"


# ---- SPF records that protect nothing --------------------------------------------------------------------------------


@pytest.mark.parametrize(("spf", "rules"), [
    ({"present": True, "all_qualifier": "+"}, {"google.dns_spf_passthrough"}),
    ({"present": True, "all_qualifier": "?"}, {"google.dns_spf_passthrough"}),
    ({"present": True, "all_qualifier": None, "mechanisms": ["mx"]}, {"google.dns_spf_passthrough"}),
    ({"present": True, "all_qualifier": None, "mechanisms": ["redirect=_spf.example.net"]}, set()),
    ({"present": True, "all_qualifier": "-", "multiple_records": True}, {"google.dns_spf_multiple_records"}),
    ({"present": True, "all_qualifier": "~", "multiple_records": False}, set()),
    ({"present": False}, {"google.dns_spf_missing"}),
])
def test_a_google_domain_with_an_open_or_void_spf_record_has_a_finding(spf: dict[str, Any], rules: set[str]) -> None:
    posture = {"id": "example.com", "domain": "example.com", "spf": spf}
    findings = {row["rule_id"]: row for row in build_google_findings({"google_dns_posture": _section(posture)}, now=NOW)}
    assert {rule for rule in findings if rule.startswith("google.dns_spf")} == rules
    assert all(findings[rule]["severity"] == "high" for rule in rules - {"google.dns_spf_missing"})
    alias = build_google_findings({"google_dns_posture": _section({**posture, "alias": True})}, now=NOW)
    assert not [row for row in alias if row["rule_id"].startswith("google.dns_spf")]


# ---- calendar, mailbox, group and sampled reads carry their gap on the raw section -----------------------------------


def test_calendars_past_the_limit_are_a_recorded_gap() -> None:
    class _Client:
        def list_calendar_resources(self, **_kwargs: Any) -> list[dict[str, Any]]:
            return [{"resourceId": "r1", "resourceEmail": "room@example.com"}]

        def list_calendar_list(self, **_kwargs: Any) -> list[dict[str, Any]]:
            return [{"id": "team@example.com"}]

        def list_calendar_acl(self, _calendar_id: str, **_kwargs: Any) -> list[dict[str, Any]]:
            return []

    result = GoogleCalendarPostureCollector().run({"client": _Client(), "top": 1})
    [gap] = [row for row in result.coverage if row["name"] == "calendarAclsFanout"]
    assert result.status == "partial"
    assert (gap["status"], gap["fanout_total"], gap["fanout_limit"]) == ("partial", 2, 1)
    marked = mark_incomplete_sections("google_calendar_posture", result.payload, result.coverage)["calendarAcls"]
    assert (marked["collection_truncated"], marked["truncation_reason"]) == (True, "fanout_limit")
    whole = GoogleCalendarPostureCollector().run({"client": _Client()})
    assert whole.status == "ok"


def test_a_sampled_drive_read_stays_a_sample_when_its_raw_section_is_replayed() -> None:
    row = {"collector": "google_drive_posture", "name": "driveFiles", "status": "ok", "bounded_sample": True,
           "collection_truncated": False, "result_limit": 500}
    payload = mark_incomplete_sections("google_drive_posture", {"driveFiles": {"value": [{"id": "f1"}]}}, [row])
    assert payload["driveFiles"] == {
        "value": [{"id": "f1"}], "bounded_sample": True, "collection_truncated": False, "result_limit": 500}
    assert replay_coverage_rows("google_drive_posture", payload) == []
    snapshot = {"bounded_samples": {"records": bounded_sample_records([], {"google_drive_posture": payload})}}
    assert bounded_sample_gap("google.drive_anyone_with_link", snapshot) == "bounded_sample:google_drive_posture.driveFiles"


class _Mailboxes:
    per_user_delegation = True

    def get_gmail_settings_for_user(self, user_email: str) -> dict[str, Any]:
        if user_email.startswith("broken"):
            raise OSError("connection reset")
        return {"userEmail": user_email, "autoForwarding": {"enabled": False}, "filters": [], "forwardingAddresses": [],
                "sendAs": [], "delegates": []}


@pytest.mark.parametrize(("emails", "top", "reason"), [
    (["ada@example.com", "bo@example.com"], 1, "fanout_limit"),
    (["ada@example.com", "broken@example.com"], None, None),
])
def test_an_unread_mailbox_is_marked_on_the_raw_section_and_replays_as_a_gap(
    emails: list[str], top: int | None, reason: str | None
) -> None:
    result = GoogleGmailSettingsCollector().run(
        {"client": _Mailboxes(), "top": top, "users": [{"primaryEmail": email} for email in emails]})
    payload = mark_incomplete_sections("google_gmail_settings", result.payload, result.coverage)
    assert payload["mailboxSettings"]["status"] == "partial"
    assert payload["mailboxSettings"].get("truncation_reason") == reason
    [row] = replay_coverage_rows("google_gmail_settings", payload)
    assert row["status"] != "ok"


def test_a_mailbox_kept_with_its_own_read_error_is_not_marked_twice() -> None:
    payload = {"mailboxSettings": {"value": [{"userEmail": "ada@example.com", "filters_error": {"error_class": "forbidden"}}]}}
    row = {"collector": "google_gmail_settings", "name": "mailboxSettings:ada@example.com", "status": "partial",
           "error_class": "forbidden"}
    assert mark_incomplete_sections("google_gmail_settings", payload, [row]) == payload


def test_a_failed_group_settings_read_is_marked_on_the_raw_section() -> None:
    row = {"collector": "google_groups_settings", "name": "groupSettings:team@example.com", "status": "failed",
           "error_class": "forbidden"}
    marked = mark_incomplete_sections("google_groups_settings", {"groupSettings": {"value": []}}, [row])
    assert (marked["groupSettings"]["status"], marked["groupSettings"]["error_class"]) == ("partial", "forbidden")


# ---- sign-in evidence Google did not return --------------------------------------------------------------------------


def _unknown(*users: dict[str, Any]) -> dict[str, dict[str, Any]]:
    findings = build_google_findings({"google_users": _section(*users)}, now=NOW)
    return {row["returned_value"]["check"]: row["returned_value"]
            for row in findings if row["rule_id"] == "google.evidence_unknown"}


def test_absent_two_step_and_login_evidence_names_every_rule_it_leaves_unjudged() -> None:
    admin = {"id": "a", "primary_email": "admin@example.com", "is_admin": True}
    user = {"id": "u", "primary_email": "user@example.com", "is_admin": False, "is_delegated_admin": False, "is_enforced_in_2sv": True,
            "last_login_time": "2026-11-28T00:00:00Z"}
    unknown = _unknown(admin, user)
    assert unknown["user_2sv_enforcement"]["rules_not_evaluated"] == [
        "google.user_2sv_not_enrolled", "google.admin_2sv_not_enforced", "google.admin_2sv_not_enrolled"]
    assert unknown["user_2sv_enforcement"]["objects_without_field"] == 2
    assert unknown["user_login_time"]["rules_not_evaluated"] == [
        "google.stale_user", "google.never_logged_in_user", "google.admin_stale_login"]
    # The admin rules judge a suspended admin too.
    assert "google.admin_stale_login" in _unknown({**admin, "suspended": True})["user_login_time"]["rules_not_evaluated"]
    complete = {"is_enforced_in_2sv": True, "is_enrolled_in_2sv": True, "last_login_time": "2026-11-28T00:00:00Z"}
    assert _unknown({**admin, **complete}, {**user, **complete}) == {}
