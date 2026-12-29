"""Google Workspace lists are collected to their last row unless the operator limits them, and a list
that was cut short is a coverage gap that makes the run partial."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from weakref import ref

import pytest

from auditex import cli as auditex_cli
from auditex.google_workspace import run as google_run
from auditex.google_workspace.client import CollectedRows, GoogleWorkspaceClient
from auditex.google_workspace.collectors import (
    STREAM_SAMPLE_LIMIT,
    GoogleDevicesCollector,
    GoogleDirectoryCollector,
    GoogleDrivePostureCollector,
    GoogleGmailSettingsCollector,
    GoogleGroupsSettingsCollector,
    GoogleReportsCollector,
    mark_incomplete_sections,
)
from auditex.google_workspace.normalize import build_google_normalized_snapshot
from auditex.google_workspace.run import GoogleRunConfig, run_google_live
from auditex.setup_guide import build_setup_guide
from azure_tenant_audit.baselines import rule_inputs_gap
from azure_tenant_audit.collection_gaps import list_truncations

USERS = 250
GROUPS = 130
DEVICES = 160
TOKENS = 120


class _Request:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload

    def execute(self) -> dict[str, Any]:
        return self.payload


class _Endpoint:
    """A Google list endpoint that pages ``rows`` by ``maxResults`` and ``pageToken``."""

    def __init__(self, key: str, rows: list[dict[str, Any]], calls: list[dict[str, Any]]) -> None:
        self.key = key
        self.rows = rows
        self.calls = calls

    def list(self, **kwargs: Any) -> _Request:
        self.calls.append(kwargs)
        size = kwargs.get("maxResults") or kwargs.get("pageSize") or 100
        start = int(kwargs.get("pageToken") or 0)
        payload: dict[str, Any] = {self.key: self.rows[start:start + size]}
        if start + size < len(self.rows):
            payload["nextPageToken"] = str(start + size)
        return _Request(payload)


def _client(*, users: int = USERS, groups: int = GROUPS, devices: int = DEVICES, tokens: int = TOKENS) -> tuple[GoogleWorkspaceClient, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []

    def rows(prefix: str, count: int) -> list[dict[str, Any]]:
        return [{"id": f"{prefix}-{i}", "primaryEmail": f"{prefix}{i}@example.com", "email": f"{prefix}{i}@example.com"} for i in range(count)]

    user_endpoint = _Endpoint("users", rows("u", users), calls)
    directory = SimpleNamespace(
        users=lambda: user_endpoint,
        groups=lambda: _Endpoint("groups", rows("g", groups), calls),
        members=lambda: _Endpoint("members", rows("m", 3), calls),
        orgunits=lambda: SimpleNamespace(list=lambda **_k: _Request({"organizationUnits": []})),
        domains=lambda: SimpleNamespace(list=lambda **_k: _Request({"domains": []})),
        roles=lambda: _Endpoint("items", [], calls),
        roleAssignments=lambda: _Endpoint("items", [], calls),
        tokens=lambda: SimpleNamespace(list=lambda **_k: _Request({"items": [{"clientId": f"app-{i}"} for i in range(tokens)]})),
        mobiledevices=lambda: _Endpoint("mobiledevices", rows("mob", devices), calls),
        chromeosdevices=lambda: _Endpoint("chromeosdevices", rows("chr", devices), calls),
    )
    client = GoogleWorkspaceClient(credentials=None, customer_id="C1", page_size=100)
    assert client._services is not None
    client._services[("admin", "directory_v1")] = directory
    return client, calls


def _coverage(result: Any, name: str) -> dict[str, Any]:
    return next(row for row in result.coverage if row["name"] == name)


# ---- default: every list is paged to its last row ---------------------------------------------------


@pytest.mark.parametrize("context", [{}, {"top": None}, {"top": 0}])
def test_google_users_groups_tokens_and_devices_have_no_default_cap(context: dict[str, Any]) -> None:
    client, _calls = _client(users=USERS, groups=GROUPS, tokens=TOKENS)

    directory = GoogleDirectoryCollector().run({"client": client, "domain": None, **context})
    devices = GoogleDevicesCollector().run({"client": client, **context})

    assert len(directory.payload["users"]["value"]) == USERS
    assert len(directory.payload["groups"]["value"]) == GROUPS
    assert len(directory.payload["oauthGrants"]["value"]) == TOKENS * USERS
    assert len(devices.payload["mobileDevices"]["value"]) == DEVICES
    assert len(devices.payload["chromeosDevices"]["value"]) == DEVICES
    for result in (directory, devices):
        assert result.status == "ok"
        assert not [row for row in result.coverage if row.get("collection_truncated")]
        assert list_truncations(result.coverage) == []


def test_google_default_is_not_a_100_row_cap() -> None:
    assert GoogleRunConfig(tenant_name="x", out=Path(".")).top is None
    args = auditex_cli._build_google_parser().parse_args(["run"])
    assert args.top is None
    assert auditex_cli._google_config_from_args(args).top is None


# ---- an explicit limit is recorded as a coverage gap ------------------------------------------------


def test_google_explicit_limit_is_a_coverage_gap_for_each_cut_list() -> None:
    client, _calls = _client()

    directory = GoogleDirectoryCollector().run({"client": client, "top": 100, "domain": None})
    devices = GoogleDevicesCollector().run({"client": client, "top": 100})

    for result, names in ((directory, ("users", "groups", "oauthGrants:u0@example.com")), (devices, ("mobileDevices", "chromeosDevices"))):
        assert result.status == "partial"
        for name in names:
            row = _coverage(result, name)
            assert row["status"] == "partial", name
            assert row["item_count"] == 100
            assert row["collection_truncated"] is True
            assert row["truncation_reason"] == "operator_limit"
            assert row["result_limit"] == 100
            assert row["error_class"] == "collection_limit"
    assert {item["list"] for item in list_truncations(directory.coverage)} >= {"users", "groups", "oauthGrants:u0@example.com"}
    assert _coverage(directory, "roles")["collection_truncated"] is False


def test_google_limit_equal_to_the_list_length_is_not_a_gap() -> None:
    client, _calls = _client(users=100, groups=100, devices=100, tokens=100)

    directory = GoogleDirectoryCollector().run({"client": client, "top": 100, "domain": None})

    assert directory.status == "ok"
    assert list_truncations(directory.coverage) == []


def test_google_client_reports_whether_a_list_continued() -> None:
    client, _calls = _client()

    cut = client.list_directory("users", top=100)
    whole = client.list_directory("users", top=USERS)
    unlimited = client.list_directory("users")
    tokens = client.list_user_tokens("u0@example.com", top=50)

    assert (len(cut), cut.truncated, cut.result_limit) == (100, True, 100)
    assert (len(whole), whole.truncated) == (USERS, False)
    assert (len(unlimited), unlimited.truncated) == (USERS, False)
    assert (len(tokens), tokens.truncated) == (50, True)
    assert isinstance(cut, CollectedRows) and isinstance(cut, list)


def test_google_event_logs_and_file_crawls_are_a_bounded_sample_unless_limited() -> None:
    seen: list[int | None] = []

    class Client:
        def list_report_activities(self, application: str, *, top: int | None = None, **_k: Any) -> CollectedRows:
            seen.append(top)
            return CollectedRows([{"id": 1}] * (top or 0), truncated=True, result_limit=top)

        def list_drive_files(self, *, top: int | None = None, **_k: Any) -> CollectedRows:
            seen.append(top)
            return CollectedRows([{"id": 1}] * (top or 0), truncated=True, result_limit=top)

        def list_shared_drives(self, *, top: int | None = None) -> CollectedRows:
            return CollectedRows([], result_limit=top)

    default = GoogleReportsCollector().run({"client": Client(), "top": None})
    files = GoogleDrivePostureCollector().run({"client": Client(), "top": None})

    assert seen.count(STREAM_SAMPLE_LIMIT) == len(GoogleReportsCollector.applications) + 1
    for result in (default, files):
        assert result.status == "ok"
        assert [row for row in result.coverage if row.get("bounded_sample")]
        assert list_truncations(result.coverage) == []

    limited = GoogleReportsCollector().run({"client": Client(), "top": 10})

    assert limited.status == "partial"
    assert all(row["collection_truncated"] for row in limited.coverage)


# ---- the gap reaches the normalized output, the manifest and the exit status ------------------------


def test_google_normalized_snapshot_records_cut_lists_not_busy_collectors() -> None:
    client, _calls = _client()
    result = GoogleDirectoryCollector().run({"client": client, "top": 100, "domain": None})

    normalized = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        collector_payloads={"google_directory": result.payload},
        coverage_rows=result.coverage,
        result_rows=[{"name": "google_directory", "status": result.status, "item_count": result.item_count}],
        top_limit=100,
    )

    snapshot = normalized["snapshot"]
    gaps = {row["source"]: row for row in normalized["collection_gaps"]["records"]}
    assert snapshot["top_limit"] == 100
    assert snapshot["sample_truncated"] is True
    assert "google_directory.users" in snapshot["truncated_sections"]
    assert snapshot["collection_gap_count"] == len(gaps)
    users = gaps["google_directory.users"]
    assert (users["rows_collected"], users["reason"], users["result_limit"]) == (100, "operator_limit", 100)


def test_a_collector_that_returns_many_rows_is_not_truncated_by_coincidence() -> None:
    # The old check flagged a collector whose total item count reached --top, however its lists ended.
    snapshot = build_google_normalized_snapshot(
        tenant_name="Example",
        run_id="run1",
        collector_payloads={"google_directory": {"users": {"value": [{"id": "u-1", "primaryEmail": "a@example.com"}]}}},
        result_rows=[{"name": "google_directory", "status": "ok", "item_count": 500}],
        coverage_rows=[{"collector": "google_directory", "name": "users", "status": "ok", "item_count": 1, "collection_truncated": False}],
        top_limit=500,
    )["snapshot"]

    assert snapshot["top_limit"] == 500
    assert snapshot["sample_truncated"] is False
    assert snapshot["truncated_sections"] == []


def _live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, top: int | None, collectors: str = "google_directory,google_devices",
) -> tuple[int, Path]:
    client, _calls = _client(users=30, groups=12, devices=25, tokens=4)
    monkeypatch.setattr(google_run, "REGISTRY", {"google_directory": GoogleDirectoryCollector(), "google_devices": GoogleDevicesCollector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: client)
    rc = run_google_live(
        GoogleRunConfig(
            tenant_name="Example",
            out=tmp_path,
            run_name="gaps",
            domain=None,
            customer_id="C1",
            subject="admin@example.com",
            service_account_key=tmp_path / "service-account.json",
            collectors=collectors,
            top=top,
            page_size=10,
        )
    )
    return rc, tmp_path / "Example-gaps"


def test_a_google_run_without_a_limit_is_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rc, run_dir = _live(tmp_path, monkeypatch, None)

    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert rc == 0
    assert manifest["overall_status"] == "ok"
    assert "top_limit" not in manifest
    assert manifest["coverage_gaps"] == []
    assert not (run_dir / "normalized" / "collection_gaps.json").exists()


def test_a_collector_named_twice_is_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    once_rc, once = _live(tmp_path / "once", monkeypatch, None)
    rc, run_dir = _live(tmp_path / "twice", monkeypatch, None, "google_directory,google_devices, google_directory")

    def read(folder: Path, name: str) -> Any:
        return json.loads((folder / name).read_text(encoding="utf-8"))

    assert rc == once_rc == 0
    assert read(run_dir, "validation.json")["issues"] == []
    assert read(run_dir, "run-manifest.json")["selected_collectors"] == ["google_directory", "google_devices"]
    counts = [(row["name"], row["item_count"], row["coverage_rows"]) for row in read(run_dir, "summary.json")["collectors"]]
    assert [name for name, *_ in counts] == ["google_directory", "google_devices"]
    assert counts == [(row["name"], row["item_count"], row["coverage_rows"]) for row in read(once, "summary.json")["collectors"]]


def test_the_setup_guide_names_a_repeated_collector_once_as_the_run_does() -> None:
    once = build_setup_guide(provider="google", collectors="google_directory,google_devices")
    assert once["selected_collectors"] == ["google_directory", "google_devices"]
    assert build_setup_guide(provider="google", collectors="google_directory,google_devices,google_directory") == once


def test_a_google_run_with_a_limit_is_partial_and_records_the_gap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rc, run_dir = _live(tmp_path, monkeypatch, 10)

    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    gaps = json.loads((run_dir / "normalized" / "collection_gaps.json").read_text(encoding="utf-8"))

    assert rc == 1
    assert manifest["overall_status"] == "partial"
    assert manifest["top_limit"] == 10
    assert manifest["sample_truncated"] is True
    assert validation["valid"] is True, validation["issues"]
    truncated = {
        (item["collector"], item["list"]): item
        for gap in manifest["coverage_gaps"]
        for item in gap.get("truncated_lists", [])
    }
    for key in (("google_directory", "users"), ("google_directory", "groups"), ("google_devices", "mobileDevices"), ("google_devices", "chromeosDevices")):
        assert truncated[key]["rows_collected"] == 10
        assert truncated[key]["reason"] == "operator_limit"
    assert {row["source"] for row in gaps["records"]} >= {f"{collector}.{name}" for collector, name in truncated}


def test_a_cut_google_list_raises_a_collector_issue_that_says_to_rerun_without_the_limit() -> None:
    from auditex.google_workspace.findings import build_google_findings

    client, _calls = _client()
    result = GoogleDirectoryCollector().run({"client": client, "top": 10, "domain": None})
    diagnostics = [row for row in result.coverage if row.get("status") != "ok"]

    findings = build_google_findings({"snapshot": {}}, diagnostics=diagnostics)

    users = next(item for item in findings if item["affected_objects"] == ["google_directory:users"])
    assert users["rule_id"] == "google.collector_issue"
    assert "--top" in users["remediation"]
    assert "operator row limit" in users["returned_value"]


def test_a_top_above_the_stream_sample_does_not_raise_it_on_google_or_microsoft_365() -> None:
    from auditex.google_workspace.collectors import _stream_limit

    assert [_stream_limit(top) for top in (None, 0, 2000, 500, 499, 100)] == [
        (STREAM_SAMPLE_LIMIT, True),
        (STREAM_SAMPLE_LIMIT, True),
        (STREAM_SAMPLE_LIMIT, True),
        (STREAM_SAMPLE_LIMIT, True),
        (499, False),
        (100, False),
    ]
    asked: list[int | None] = []

    class Client:
        def list_report_activities(self, application: str, *, top: int | None = None, **_k: Any) -> CollectedRows:
            asked.append(top)
            return CollectedRows([{"id": 1}] * (top or 0), truncated=True, result_limit=top)

    result = GoogleReportsCollector().run({"client": Client(), "top": 2000})

    assert set(asked) == {STREAM_SAMPLE_LIMIT}
    assert result.status == "ok"
    assert all(row["bounded_sample"] and not row["collection_truncated"] for row in result.coverage)


# ---- one call per user or group ----------------------------------------------------------------------


class _Refused(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.status_code = status


class _FanoutClient:
    """A domain whose per-object reads fail with the status ``answer`` gives for the object, or succeed on ``None``."""

    per_user_delegation = True

    def __init__(self, answer: Any = lambda _key: None, *, users: int = 40, groups: int = 40) -> None:
        self.answer = answer
        self.lists = {
            "users": [{"id": f"u{i}", "primaryEmail": f"u{i:02}@example.com"} for i in range(users)],
            "groups": [{"id": f"g{i}", "email": f"g{i:02}@example.com"} for i in range(groups)],
        }
        self.listed: list[str] = []
        self.tried: list[str] = []

    def _object(self, key: str) -> None:
        self.tried.append(key)
        if status := self.answer(key):
            raise _Refused(status)

    def list_directory(self, resource: str, *, top: int | None = None) -> list[dict[str, Any]]:
        self.listed.append(resource)
        rows = self.lists.get(resource, [])
        return CollectedRows(rows[:top], truncated=bool(top and len(rows) > top), result_limit=top)

    def list_group_members(self, group: str, **_kwargs: Any) -> list[dict[str, Any]]:
        return []

    def list_user_tokens(self, user: str, **_kwargs: Any) -> list[dict[str, Any]]:
        self._object(user)
        return [{"clientId": "app"}]

    def get_gmail_settings_for_user(self, user: str) -> dict[str, Any]:
        self._object(user)
        return {"userEmail": user, "imap": {"enabled": False}}

    def get_group_settings(self, group: str) -> dict[str, Any]:
        self._object(group)
        return {"email": group}


def test_the_oauth_grant_read_has_a_limit_of_its_own_and_reads_administrators_and_active_users_first() -> None:
    client = _FanoutClient(users=6)
    client.lists["users"][0]["suspended"] = True
    client.lists["users"][4]["isDelegatedAdmin"] = True

    result = GoogleDirectoryCollector().run({"client": client, "oauth_user_limit": 3})

    assert client.tried == ["u04@example.com", "u01@example.com", "u02@example.com"]
    assert len(result.payload["users"]["value"]) == 6  # the users list itself is not cut
    row = _coverage(result, "oauthGrantsFanout")
    assert (row["status"], row["truncation_reason"], row["fanout_limit"], row["fanout_total"]) == (
        "partial", "fanout_limit", 3, 6)
    assert result.status == "partial"
    marked = mark_incomplete_sections("google_directory", result.payload, result.coverage)
    assert marked["oauthGrants"]["collection_truncated"] is True and "status" not in marked["users"]


def test_the_oauth_user_limit_is_an_option_of_the_run() -> None:
    parser = auditex_cli._build_google_parser()
    config = auditex_cli._google_config_from_args(parser.parse_args(["run", "--oauth-user-limit", "50"]))
    assert (config.oauth_user_limit, config.top, config.page_size) == (50, None, None)
    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--oauth-user-limit", "0"])


@pytest.mark.parametrize(("collector", "name", "section"), [
    (GoogleDirectoryCollector(), "oauthGrantsFanout", "oauthGrants"),
    (GoogleGmailSettingsCollector(), "mailboxSettingsFanout", "mailboxSettings"),
    (GoogleGroupsSettingsCollector(), "groupSettingsFanout", "groupSettings"),
])
def test_a_read_that_every_object_refuses_stops_and_names_the_cause(collector: Any, name: str, section: str) -> None:
    client = _FanoutClient(lambda _key: 403)

    result = collector.run({"client": client})

    assert len(client.tried) == 10
    row = _coverage(result, name)
    assert row["error_class"] == "insufficient_permissions" and "30 of 40 were not tried" in row["error"]
    assert (row["rows_collected"], row["fanout_total"], row["status"]) == (0, 40, "partial")
    assert mark_incomplete_sections(collector.name, result.payload, result.coverage)[section]["status"] == "partial"


def test_refusals_after_a_read_object_do_not_stop_the_others_but_an_outage_does() -> None:
    refused = _FanoutClient(lambda key: 403 if key > "g00@example.com" else None)
    GoogleGroupsSettingsCollector().run({"client": refused})
    assert len(refused.tried) == 40

    down = _FanoutClient(lambda key: 503 if key > "g04@example.com" else None)
    result = GoogleGroupsSettingsCollector().run({"client": down})
    assert len(down.tried) == 15
    row = _coverage(result, "groupSettingsFanout")
    assert (row["error_class"], row["rows_collected"]) == ("google_transient", 5)


@pytest.mark.parametrize("top", [None, 5])
def test_the_later_collectors_use_the_users_and_groups_that_the_directory_collector_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, top: int | None
) -> None:
    client = _FanoutClient(users=8, groups=8)
    tracked = {}
    directory_lists = google_run._directory_lists
    write_raw = google_run.AuditWriter.write_raw

    def track_lists(output):
        lists = directory_lists(output)
        tracked.update({name: ref(rows) for name, rows in lists.items()})
        return lists

    def verify_directory_lifetime(writer, name, payload):
        if name == "google_gmail_settings":
            assert set(tracked) == {"users", "groups"}
            assert all(reference() is None for reference in tracked.values())
        return write_raw(writer, name, payload)

    monkeypatch.setattr(google_run, "_directory_lists", track_lists)
    monkeypatch.setattr(google_run.AuditWriter, "write_raw", verify_directory_lifetime)
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_a, **_k: client)

    run_google_live(GoogleRunConfig(
        tenant_name="T", out=tmp_path, top=top,
        collectors="google_directory,google_gmail_settings,google_groups_settings",
    ))

    assert (client.listed.count("users"), client.listed.count("groups")) == (1, 1)
    (run_dir,) = tmp_path.iterdir()
    raw = json.loads((run_dir / "raw/google_directory.json").read_text(encoding="utf-8"))
    for name in tracked:
        assert raw[name]["value"] == client.lists[name][:top]
    rows = {(row["collector"], row["name"]): row
            for row in json.loads((run_dir / "coverage.json").read_text(encoding="utf-8"))}
    for collector, name in (("google_gmail_settings", "users"), ("google_groups_settings", "groups")):
        row = rows[collector, name]
        # The cut comes along with the list, and a list of another collector proves no scope of this one.
        assert (row["status"], row["authenticated_read"]) == ("partial" if top else "ok", False)
        assert row["collection_truncated"] is bool(top)


def test_a_failed_users_list_is_read_again_by_the_next_collector() -> None:
    client = _FanoutClient(users=2)
    client.lists["users"] = []
    output = google_run.CollectorRunner().run(GoogleDirectoryCollector(), {"client": client})
    assert "users" not in google_run._directory_lists(output)


# ---- report logs -------------------------------------------------------------------------------------


@pytest.mark.parametrize(("rule", "log"), [
    ("google.login_suspicious_event", "loginActivities"),
    ("google.admin_privilege_event", "adminActivities"),
])
def test_a_report_log_read_over_a_time_window_does_not_clear_its_rule(rule: str, log: str) -> None:
    client = SimpleNamespace(list_report_activities=lambda _application, **_k: [])

    def snapshot(**window: str) -> dict[str, Any]:
        result = GoogleReportsCollector().run({"client": client, **window})
        return build_google_normalized_snapshot(
            tenant_name="T", run_id="r", collector_payloads={"google_reports": result.payload}, coverage_rows=result.coverage)

    assert rule_inputs_gap(rule, snapshot()) is None
    assert rule_inputs_gap(rule, snapshot(since="2026-12-01T00:00:00Z")) == f"time_window_limited:google_reports.{log}"


def test_a_report_log_keeps_only_what_a_rule_or_an_investigator_needs() -> None:
    def activity(event: dict[str, Any]) -> dict[str, Any]:
        return {
            "kind": "admin#reports#activity", "ipAddress": "192.0.2.7", "etag": "e",
            "id": {"time": "2026-12-01T00:00:00.000Z", "uniqueQualifier": "7", "applicationName": "login", "customerId": "C1"},
            "actor": {"email": "ada@example.com", "profileId": "1"}, "events": [event],
        }

    events = {
        "login": {"name": "login_success", "type": "login", "parameters": [
            {"name": "is_suspicious", "boolValue": True}, {"name": "login_type", "value": "google_password"}]},
        "drive": {"name": "view", "parameters": [{"name": "doc_title", "value": "Board minutes"}]},
        "admin": {"name": "CHANGE_APPLICATION_SETTING", "parameters": [{"name": "OLD_VALUE", "value": "secret"}]},
    }
    client = SimpleNamespace(list_report_activities=lambda application, **_k: (
        [activity(events[application])] if application in events else []))

    result = GoogleReportsCollector().run({"client": client})

    kept = {"id": {"time": "2026-12-01T00:00:00.000Z", "uniqueQualifier": "7"}, "actor": {"email": "ada@example.com"}}
    assert result.payload["loginActivities"]["value"] == [
        {**kept, "events": [{"name": "login_success", "parameters": [{"name": "is_suspicious", "boolValue": True}]}]}]
    assert result.payload["driveActivities"]["value"] == [{**kept, "events": [{"name": "view"}]}]
    assert result.payload["adminActivities"]["value"] == [{**kept, "events": [{"name": "CHANGE_APPLICATION_SETTING"}]}]


@pytest.mark.parametrize(("events", "kept"), [
    ({"name": "suspicious_login"}, []),
    ([None, {"name": "logout"}], [{"events": [{"name": "logout"}]}]),
    # What can be read of a damaged event still counts.
    ([{"name": "suspicious_login", "parameters": "x"}], [{"events": [{"name": "suspicious_login"}]}]),
])
def test_an_unreadable_report_event_makes_a_live_log_partial(events: Any, kept: list[dict[str, Any]]) -> None:
    client = SimpleNamespace(
        list_report_activities=lambda application, **_k: [{"events": events}] if application == "login" else [])
    result = GoogleReportsCollector().run({"client": client})
    row = _coverage(result, "loginActivities")
    assert (row["status"], row["error_class"]) == ("partial", "malformed_response")
    assert result.payload["loginActivities"]["value"] == kept


def test_a_replayed_sample_drops_what_a_live_read_never_asks_for(tmp_path: Path) -> None:
    marker = "door code 4711"
    sample = {
        "google_directory": {"groups": {"value": [{"id": "g1", "email": "all@example.com", "description": marker}]}},
        "google_calendar_posture": {
            "calendars": {"value": [{"id": "c1", "summary": "Team", "description": marker, "location": marker}]},
            "calendarResources": {"value": [{"resourceId": "r1", "resourceDescription": marker, "userVisibleDescription": marker}]},
        },
        "google_gmail_settings": {"mailboxSettings": {"value": [{
            "userEmail": "ada@example.com",
            "sendAs": [{"sendAsEmail": "ada@example.com", "smtpMsa": {"host": "smtp.example.net", "username": marker}}]}]}},
        "google_reports": {"driveActivities": {"value": [{
            "id": {"uniqueQualifier": "1"}, "ipAddress": marker,
            "events": [{"name": "view", "parameters": [{"name": "doc_title", "value": marker}]}]}]}},
    }
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")

    google_run.run_google_offline(
        sample_path=path, out=tmp_path / "out", tenant_name="T", run_name="r", domain="example.com", customer_id=None)

    files = [item for item in (tmp_path / "out" / "T-r").rglob("*") if item.is_file()]
    assert files
    assert [item.name for item in files if marker.encode() in item.read_bytes()] == []


def test_a_cut_list_of_one_group_or_user_is_named_by_its_kind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``groupMembers:<address>`` names a person or a group in files that only say which lists were cut. The gap record
    keeps the full name, so that the list can be found."""
    _, run_dir = _live(tmp_path, monkeypatch, 2)

    def read(name: str) -> dict:
        return json.loads((run_dir / name).read_text(encoding="utf-8"))

    cut = read("normalized/snapshot.json")["truncated_sections"]
    assert cut == read("ai_context.json")["counts"]["truncated_sections"] == read("run-manifest.json")["truncated_sections"]
    assert {"google_directory.users", "google_directory.groupMembers", "google_directory.oauthGrants"} <= set(cut)
    assert cut == sorted(set(cut)) and not [name for name in cut if ":" in name or "@" in name]
    assert any("@" in row["list"] for row in read("normalized/collection_gaps.json")["records"])
