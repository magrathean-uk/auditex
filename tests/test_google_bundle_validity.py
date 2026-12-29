"""GWS-R2: an offline Google Workspace run never exits 0 with a bundle that fails its contract validation.

Round 1 of the Google Workspace attack loop found offline runs that wrote ``overall_status: ok`` and exited 0 while
``validation.json`` said invalid, so ``report customer-pack`` refused the run. The triggers were a repeated Google id
(users, groups, Drive files), a Drive file with two ``anyone`` permissions under one rule, a lone UTF-16 surrogate in
an id or address, and two unreadable mailbox addresses in one sample. Each now gives a valid bundle and a customer
pack; anything that still invalidates a bundle makes the run exit 1, never 0.

The review of the first fix added three rules: a colliding record's suffix follows from its content, never its place
in the list (reordering is no drift); a record repeated identically is one record, so no count changes; and a lone
surrogate becomes a visible escape (``<U+D800>``), so ids that differ only there never merge.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from auditex.google_workspace.findings import build_google_findings
from auditex.google_workspace.normalize import build_google_normalized_snapshot

LINK_WRITER = {"id": "p1", "type": "anyone", "role": "writer", "allowFileDiscovery": True}
LINK_READER = {"id": "p2", "type": "anyone", "role": "reader", "allowFileDiscovery": True}
# The suffix a colliding record gets: "~" and the first eight (or more) hex characters of its content digest.
SUFFIXED = re.compile(r"~[0-9a-f]{8,64}")


def _sample(**directory: Any) -> dict[str, Any]:
    users = directory.pop("users", [
        {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True},
        {"id": "u-2", "primaryEmail": "user@example.com", "isAdmin": False, "isEnrolledIn2Sv": True},
    ])
    groups = directory.pop("groups", [{"id": "g-1", "email": "all@example.com", "name": "All"}])
    sample: dict[str, Any] = {
        "google_directory": {
            "users": {"value": users},
            "groups": {"value": groups},
            "domains": {"value": [{"domainName": "example.com", "verified": True, "isPrimary": True}]},
        },
    }
    sample.update(directory)
    return sample


def _run(tmp_path: Path, sample: dict[str, Any]) -> tuple[int, Path]:
    from auditex.google_workspace.run import run_google_offline

    sample_path = tmp_path / "sample.json"
    # ensure_ascii keeps a lone surrogate as its \\udbff escape, as a real sample file carries it.
    sample_path.write_text(json.dumps(sample, ensure_ascii=True), encoding="utf-8")
    rc = run_google_offline(
        sample_path=sample_path, out=tmp_path / "out", tenant_name="Example", run_name="r2",
        domain="example.com", customer_id=None,
    )
    return rc, tmp_path / "out" / "Example-r2"


def _assert_valid_with_pack(tmp_path: Path, run_dir: Path) -> None:
    from auditex.cli import verify_customer_pack, write_customer_pack

    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert manifest["contract_status"] == "valid"
    write_customer_pack(str(run_dir), str(tmp_path / "pack"))
    assert verify_customer_pack(str(tmp_path / "pack"))["valid"] is True


def _records(run_dir: Path, section: str) -> list[dict[str, Any]]:
    return json.loads((run_dir / "normalized" / f"{section}.json").read_text(encoding="utf-8"))["records"]


def _findings(run_dir: Path) -> list[dict[str, Any]]:
    path = run_dir / "findings" / "findings.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def test_a_repeated_user_id_gives_a_valid_bundle_and_a_customer_pack(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _sample(users=[
        {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": False},
        {"id": "u-1", "primaryEmail": "other@example.com", "isAdmin": True, "isEnforcedIn2Sv": False},
    ]))
    # Two different accounts under one id cannot be joined (whose roles, whose OU), so the read is a visible gap
    # (R1b): exit 1 with a users collector issue, never a silent change to the admin checks.
    assert rc == 1
    assert "google.collector_issue:google_directory:users" in {item["id"] for item in _findings(run_dir)}
    _assert_valid_with_pack(tmp_path, run_dir)
    users = _records(run_dir, "google_users")
    # Both users are kept; one keeps the bare key, the other is told apart by a content-hash suffix on key and id.
    assert sorted(row["primary_email"] for row in users) == ["admin@example.com", "other@example.com"]
    bare = [row for row in users if row["key"] == "google_user:u-1"]
    suffixed = [row for row in users if row["key"] != "google_user:u-1"]
    assert len(bare) == len(suffixed) == 1
    assert bare[0]["id"] == "u-1"
    assert SUFFIXED.fullmatch(suffixed[0]["key"].removeprefix("google_user:u-1"))
    assert suffixed[0]["id"] == "u-1" + suffixed[0]["key"].removeprefix("google_user:u-1")
    ids = [item["id"] for item in _findings(run_dir)]
    assert len(ids) == len(set(ids))


def test_a_repeated_group_id_gives_a_valid_bundle_and_a_customer_pack(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _sample(groups=[
        {"id": "g-1", "email": "all@example.com", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"},
        {"id": "g-1", "email": "sales@example.com", "name": "Sales", "whoCanJoin": "ANYONE_CAN_JOIN"},
    ]))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    keys = sorted(row["key"] for row in _records(run_dir, "google_groups"))
    assert keys[0] == "google_group:g-1" and SUFFIXED.fullmatch(keys[1].removeprefix("google_group:g-1"))


def test_a_repeated_drive_file_id_gives_a_valid_bundle_and_a_customer_pack(tmp_path: Path) -> None:
    files = [
        {"id": "file-1", "name": "Plan", "owners": [{"emailAddress": "admin@example.com"}], "permissions": [LINK_READER]},
        {"id": "file-1", "name": "Budget", "owners": [{"emailAddress": "admin@example.com"}], "permissions": [LINK_READER]},
    ]
    rc, run_dir = _run(tmp_path, _sample(google_drive_posture={"driveFiles": {"value": files}}))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    public = sorted(item["id"] for item in _findings(run_dir) if item["rule_id"] == "google.drive_public_discoverable")
    assert len(public) == 2 and public[0] == "google.drive_public_discoverable:file-1"
    assert SUFFIXED.fullmatch(public[1].removeprefix("google.drive_public_discoverable:file-1"))


def _snapshot(groups: list[dict[str, Any]] | None = None, **collectors: Any) -> dict[str, Any]:
    payloads: dict[str, Any] = dict(collectors)
    if groups is not None:
        payloads["google_directory"] = {"groups": {"value": groups}}
    return build_google_normalized_snapshot(
        tenant_name="Example", run_id="run-1", domain="example.com", collector_payloads=payloads,
    )


def test_a_suffix_never_lands_on_a_key_another_record_already_holds() -> None:
    pair = [{"id": "g-1", "email": "a@example.com"}, {"id": "g-1", "email": "b@example.com"}]
    first = [row["key"] for row in _snapshot(pair)["google_groups"]["records"]]
    suffixed = next(key for key in first if key != "google_group:g-1")
    # A third group whose own id is the suffixed key: the colliding record takes a longer digest prefix instead.
    holder = {"id": suffixed.removeprefix("google_group:"), "email": "c@example.com"}
    keys = [row["key"] for row in _snapshot([*pair, holder])["google_groups"]["records"]]
    assert len(keys) == len(set(keys)) == 3
    assert suffixed in keys
    longer = next(key for key in keys if key not in {"google_group:g-1", suffixed})
    assert longer.startswith(suffixed) and SUFFIXED.fullmatch(longer.removeprefix("google_group:g-1"))


@pytest.mark.parametrize("section", ["google_drive_files", "google_groups", "google_users"])
def test_reordering_colliding_records_changes_no_key_finding_or_evidence_ref(section: str) -> None:
    """Review P2: suffixes came from list order, so reversing two rows with one id swapped their evidence keys and
    export fingerprints (false drift in compare). They now follow from each record's content."""
    if section == "google_drive_files":
        rows = [
            {"id": "file-1", "name": "Plan", "permissions": [LINK_READER]},
            {"id": "file-1", "name": "Budget", "permissions": [LINK_WRITER]},
        ]
        payload = lambda items: {"google_drive_posture": {"driveFiles": {"value": items}}}  # noqa: E731
    elif section == "google_groups":
        rows = [
            {"id": "g-1", "email": "all@example.com", "whoCanJoin": "ANYONE_CAN_JOIN"},
            {"id": "g-1", "email": "sales@example.com", "whoCanJoin": "ALL_IN_DOMAIN_CAN_JOIN"},
        ]
        payload = lambda items: {"google_directory": {"groups": {"value": items}}}  # noqa: E731
    else:
        rows = [
            {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": False},
            {"id": "u-1", "primaryEmail": "other@example.com", "isAdmin": False, "isEnforcedIn2Sv": True},
        ]
        payload = lambda items: {"google_directory": {"users": {"value": items}}}  # noqa: E731

    def view(items: list[dict[str, Any]]) -> tuple[Any, Any]:
        snapshot = _snapshot(**payload(items))
        records = sorted(json.dumps(row, sort_keys=True) for row in snapshot[section]["records"])
        findings = sorted(
            json.dumps({
                "id": item["id"], "severity": item["severity"],
                "refs": sorted(ref["record_key"] for ref in item["evidence_refs"]),
                # A per-record finding's returned value names its record; aggregate notices list records in list order.
                "value": item.get("returned_value") if len(item["evidence_refs"]) == 1 else None,
            }, sort_keys=True)
            # The internal-domains notice cites the first record in list order whatever the ids; it is not a collision.
            for item in build_google_findings(snapshot) if item["rule_id"] != "google.internal_domains_unknown"
        )
        return records, findings

    forward, backward = view(rows), view(list(reversed(rows)))
    assert forward == backward
    assert len(forward[0]) == 2


def test_a_repeated_identical_super_admin_is_one_admin_and_keeps_the_singleton_finding(tmp_path: Path) -> None:
    """Review P2: one super admin listed twice made the high single-super-admin finding disappear."""
    admin = {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True}
    user = {"id": "u-2", "primaryEmail": "user@example.com", "isAdmin": False, "isEnrolledIn2Sv": True}
    rc, run_dir = _run(tmp_path, _sample(users=[admin, user, dict(admin)]))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    users = _records(run_dir, "google_users")
    assert [row["key"] for row in users] == ["google_user:u-1", "google_user:u-2"]
    snapshot = json.loads((run_dir / "normalized" / "snapshot.json").read_text(encoding="utf-8"))
    assert snapshot["object_counts"]["google_users"] == 2
    singleton = [item for item in _findings(run_dir) if item["rule_id"] == "google.super_admin_singleton"]
    assert len(singleton) == 1 and singleton[0]["severity"] == "high"


def test_one_super_admin_repeated_with_differing_fields_is_still_one_admin() -> None:
    """The same admin returned twice with a field that differs stays two records, but one admin for the count."""
    admin = {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True}
    snapshot = _snapshot(google_directory={"users": {"value": [
        admin, dict(admin, lastLoginTime="2026-11-01T00:00:00.000Z"),
        {"id": "u-2", "primaryEmail": "user@example.com", "isAdmin": False},
    ]}})
    assert len(snapshot["google_users"]["records"]) == 3
    rules = [item["rule_id"] for item in build_google_findings(snapshot)]
    assert rules.count("google.super_admin_singleton") == 1
    assert "google.super_admin_sprawl" not in rules


def test_identical_repeats_collapse_in_every_section_before_counting() -> None:
    files = [{"id": "file-1", "name": "Plan", "permissions": [LINK_READER]}] * 3
    snapshot = _snapshot([{"id": "g-1", "email": "a@example.com"}] * 2,
                         google_drive_posture={"driveFiles": {"value": files}})
    assert [row["key"] for row in snapshot["google_groups"]["records"]] == ["google_group:g-1"]
    assert len(snapshot["google_drive_files"]["records"]) == 1
    assert snapshot["snapshot"]["object_counts"]["google_groups"] == 1
    assert snapshot["snapshot"]["object_counts"]["google_drive_files"] == 1
    public = [item for item in build_google_findings(snapshot) if item["rule_id"] == "google.drive_public_discoverable"]
    assert len(public) == 1


def test_two_anyone_permissions_on_one_file_give_one_finding_at_the_worst_severity() -> None:
    snapshot = build_google_normalized_snapshot(
        tenant_name="Example", run_id="run-1", domain="example.com",
        collector_payloads={"google_drive_posture": {"driveFiles": {"value": [
            {"id": "file-1", "name": "Plan", "permissions": [LINK_READER, LINK_WRITER]},
        ]}}},
    )
    public = [item for item in build_google_findings(snapshot) if item["rule_id"] == "google.drive_public_discoverable"]
    assert [item["id"] for item in public] == ["google.drive_public_discoverable:file-1"]
    assert public[0]["severity"] == "high"
    assert public[0]["returned_value"]["permission"] == LINK_WRITER
    assert public[0]["returned_value"]["permissions"] == [LINK_READER, LINK_WRITER]


def test_two_anyone_permissions_on_one_file_give_a_valid_bundle(tmp_path: Path) -> None:
    files = [{"id": "file-1", "name": "Plan", "owners": [{"emailAddress": "admin@example.com"}],
              "permissions": [LINK_READER, dict(LINK_READER, id="p9")]}]
    rc, run_dir = _run(tmp_path, _sample(google_drive_posture={"driveFiles": {"value": files}}))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    public = [item for item in _findings(run_dir) if item["rule_id"] == "google.drive_public_discoverable"]
    assert len(public) == 1 and public[0]["severity"] == "medium"
    assert "permissions" in public[0]["returned_value"]


@pytest.mark.parametrize("where", ["group_email", "group_id", "drive_file_id"])
def test_a_lone_surrogate_in_an_id_or_address_gives_a_valid_bundle(tmp_path: Path, where: str) -> None:
    lone = "\udbff"
    groups: list[dict[str, Any]] = [{"id": "g-1", "email": "all@example.com", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"}]
    extra: dict[str, Any] = {}
    if where == "group_email":
        # No group id, so the record key, the finding id and the evidence ref all come from the address (review P3:
        # with an id in the fixture this passed even before the repair).
        groups = [{"email": f"This{lone} check is met.", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"}]
    elif where == "group_id":
        groups[0]["id"] = f"g{lone}1"
    else:
        extra["google_drive_posture"] = {"driveFiles": {"value": [
            {"id": f"file{lone}1", "name": "Plan", "owners": [{"emailAddress": "admin@example.com"}],
             "permissions": [LINK_READER]},
        ]}}
    rc, run_dir = _run(tmp_path, _sample(groups=groups, **extra))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["lone_surrogates_replaced"] >= 1
    assert "<U+DBFF>" in summary["data_quality_notes"][0] or "such as <U+D800>" in summary["data_quality_notes"][0]
    # Ids, record keys, finding ids and evidence refs all carry the one repaired form, never the raw escape.
    texts = [path.read_text(encoding="utf-8") for path in run_dir.rglob("*.json")]
    assert all("\\udbff" not in text for text in texts)
    assert any("<U+DBFF>" in text for text in texts)
    findings = _findings(run_dir)
    assert findings and all("\ufffd" not in item["id"] for item in findings)


TWO_CALENDARS = [{"id": "cal\ud800", "summary": "First"}, {"id": "cal\ud801", "summary": "Second"}]
PUBLIC_ON_SECOND = {"id": "default", "role": "reader", "scope": {"type": "default"}}


def _assert_calendars_stay_apart(run_dir: Path) -> None:
    calendars = sorted(row["id"] for row in _records(run_dir, "google_calendars"))
    assert calendars == ["cal<U+D800>", "cal<U+D801>"]
    public = [item for item in _findings(run_dir) if item["rule_id"] == "google.calendar_public_acl"]
    assert len(public) == 1
    assert public[0]["returned_value"]["calendar"] == "cal<U+D801>"
    assert "cal<U+D801>" in public[0]["id"]


def test_two_calendar_ids_differing_only_in_a_lone_surrogate_stay_two_calendars_offline(tmp_path: Path) -> None:
    """Review P2: ``cal\\ud800`` and ``cal\\ud801`` both became ``cal`` U+FFFD and merged, so a public-ACL finding
    named the wrong calendar. Each lone surrogate is now its own visible escape."""
    rc, run_dir = _run(tmp_path, _sample(google_calendar_posture={
        "calendarResources": {"value": []},
        "calendars": {"value": TWO_CALENDARS},
        "calendarAcls": {"value": [{"calendarId": "cal\ud801", **PUBLIC_ON_SECOND}]},
        "calendarAclsErrors": {"value": []},
    }))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    _assert_calendars_stay_apart(run_dir)


class _FakeCalendarClient:
    def list_calendar_resources(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return []

    def list_calendar_list(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return [dict(item) for item in TWO_CALENDARS]

    def list_calendar_acl(self, calendar_id: str, **_kwargs: Any) -> list[dict[str, Any]]:
        return [dict(PUBLIC_ON_SECOND)] if calendar_id == "cal\ud801" else []


def test_two_calendar_ids_differing_only_in_a_lone_surrogate_stay_two_calendars_live(tmp_path: Path, monkeypatch) -> None:
    from auditex.google_workspace import run as google_run
    from auditex.google_workspace.collectors import GoogleCalendarPostureCollector
    from auditex.google_workspace.run import GoogleRunConfig, run_google_live

    monkeypatch.setattr(google_run, "REGISTRY", {"google_calendar_posture": GoogleCalendarPostureCollector()})
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True, "missing": [], "install_hint": ""})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: _FakeCalendarClient())
    monkeypatch.setattr(google_run, "_collector_client", lambda client, _name: client, raising=False)
    out = tmp_path / "live"
    rc = run_google_live(
        GoogleRunConfig(
            tenant_name="Example", out=out, run_name="live", domain="example.com", customer_id="my_customer",
            subject="admin@example.com", service_account_key=tmp_path / "service-account.json",
            collectors="google_calendar_posture",
        ),
        command_line=["auditex", "google", "run", "--domain", "example.com"],
    )
    run_dir = out / "Example-live"
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    _assert_calendars_stay_apart(run_dir)
    raw = (run_dir / "raw" / "google_calendar_posture.json").read_text(encoding="utf-8")
    assert "cal<U+D800>" in raw and "cal<U+D801>" in raw


def test_two_unreadable_mailbox_addresses_give_each_its_own_placeholder_and_a_valid_bundle(tmp_path: Path) -> None:
    mailboxes = [
        {"userEmail": "not an address", "autoForwarding": {"enabled": False}},
        {"userEmail": "also\u0000bad", "autoForwarding": {"enabled": False}},
        {"userEmail": "admin@example.com", "autoForwarding": {"enabled": False}},
    ]
    rc, run_dir = _run(tmp_path, _sample(google_gmail_settings={"mailboxSettings": {"value": mailboxes}}))
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert (rc, manifest["overall_status"]) == (1, "partial")
    _assert_valid_with_pack(tmp_path, run_dir)
    records = _records(run_dir, "google_mailbox_settings")
    keys = [row["key"] for row in records]
    assert len(keys) == len(set(keys)) == 3
    unreadable = [row for row in records if row.get("mailbox_address") == "unreadable"]
    # Both rows carry the same settings, so both are named by that content; the repeat keeps its own record (R3).
    first = unreadable[0]["id"]
    assert re.fullmatch(r"redacted:mailbox:unreadable-[0-9a-f]{12}", first)
    assert sorted(row["id"] for row in unreadable) == [first, f"{first}-2"]
    # The placeholder never carries the unreadable text itself.
    assert {row["user_email"] for row in unreadable} == {"redacted:mailbox"}


def test_readable_mailbox_replay_completes(tmp_path: Path) -> None:
    sample = _sample(google_gmail_settings={"mailboxSettings": {"value": [
        {"userEmail": "admin@example.com", "autoForwarding": {"enabled": False}},
    ]}})
    rc, run_dir = _run(tmp_path, sample)
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    assert (rc, manifest["overall_status"]) == (0, "ok")
    (mailbox,) = _records(run_dir, "google_mailbox_settings")
    assert mailbox["user_email"] == "admin@example.com"


def test_an_invalid_bundle_makes_the_offline_run_exit_1_not_0(tmp_path: Path, monkeypatch, caplog) -> None:
    from auditex.google_workspace import run as run_module

    real = run_module.build_google_findings

    def duplicated(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        findings = real(*args, **kwargs)
        return [*findings, dict(findings[0])] if findings else findings

    monkeypatch.setattr(run_module, "build_google_findings", duplicated)
    rc, run_dir = _run(tmp_path, _sample(groups=[
        {"id": "g-1", "email": "all@example.com", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"},
    ]))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is False
    assert rc == 1
    assert "duplicate_finding_ids" in caplog.text


def test_the_singleton_admin_finding_names_the_same_record_whatever_the_row_order() -> None:
    """Delta review P2: two rows for one admin differing only in last login picked the first in input order, so
    reversing them changed the finding id, evidence key and fingerprint (false drift in compare)."""
    admin = {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True}
    rows = [admin, dict(admin, lastLoginTime="2026-11-01T00:00:00.000Z"), {"id": "u-2", "primaryEmail": "user@example.com", "isAdmin": False}]

    def singleton(users: list[dict[str, Any]]) -> dict[str, Any]:
        found = [item for item in build_google_findings(_snapshot(google_directory={"users": {"value": users}}))
                 if item["rule_id"] == "google.super_admin_singleton"]
        assert len(found) == 1
        return found[0]

    forward, backward = singleton(rows), singleton([rows[1], rows[0], rows[2]])
    assert forward["id"] == backward["id"]
    assert forward.get("evidence_refs") == backward.get("evidence_refs")


def test_saved_escaped_evidence_replays_to_the_same_text() -> None:
    """Delta review: repair must be idempotent, so replaying saved raw evidence (already escaped) changes nothing and
    compare reports no drift. A literal ``<U+D800>`` beside a raw ``\\ud800`` in one crafted sample is a known residual
    (Google's API cannot send a lone surrogate; only a hand-made sample can), documented in the output contract."""
    from azure_tenant_audit.text_validity import valid_text

    first, count = valid_text({"calendars": [{"id": "cal\ud800"}, {"id": "cal<U+D801>"}]}, escape=True)
    assert count == 1
    again, recount = valid_text(first, escape=True)
    assert again == first and recount == 0


def test_more_than_five_super_admins_give_the_sprawl_finding_and_a_valid_bundle(tmp_path: Path) -> None:
    """GWS-SPRAWL-FIX: the sprawl finding cited a key no normalised record holds, so six admins failed validation."""
    users = [
        {"id": f"u-{n}", "primaryEmail": f"admin{n}@example.com", "isAdmin": True, "isEnforcedIn2Sv": True}
        for n in range(1, 7)
    ]
    rc, run_dir = _run(tmp_path, _sample(users=users))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    sprawl = [item for item in _findings(run_dir) if item["rule_id"] == "google.super_admin_sprawl"]
    assert len(sprawl) == 1 and sprawl[0]["returned_value"] == {"super_admin_count": 6}
    held = {row["key"] for row in _records(run_dir, "google_users")}
    cited = {ref["record_key"] for ref in sprawl[0]["evidence_refs"]}
    assert cited and cited <= held
    assert cited == {f"google_user:u-{n}" for n in range(1, 7)}
    # The first admin in record-key order is the primary reference and the rest follow in that order.
    assert [ref["record_key"] for ref in sprawl[0]["evidence_refs"]] == [
        "google_user:u-1", "google_user:u-2", "google_user:u-3", "google_user:u-4", "google_user:u-5", "google_user:u-6",
    ]
    assert [row["key"] for row in _records(run_dir, "google_users")] == [
        "google_user:u-1", "google_user:u-2", "google_user:u-3", "google_user:u-4", "google_user:u-5", "google_user:u-6",
    ]


# GWS-R4: round 4 planted a second calendar's id onto a calendar (``calendars.id`` collision). Both calendars carried
# the same domain-wide ACL, so their two ACL rows became identical and collapsed as a replay: one open medium
# ``google.calendar_domain_acl`` finding disappeared with exit 0 and a valid bundle. An ACL (or a group member or
# setting) joins its parent only by that id, so whose row it is cannot be known: the run reports the collision as a
# collector issue naming the id, the read for it partial and exit 1, and the finding on the id is raised once, as
# two users sharing an id are reported (GWS-R1). Two reads of one parent are no collision.
DOMAIN_READER = {"id": "domain:example.com", "role": "reader", "scope": {"type": "domain", "value": "example.com"}}
SHARED_ID = "cal-1@example.com"


def _calendar_posture(
    calendars: list[dict[str, Any]], acls: list[dict[str, Any]], resources: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {"google_calendar_posture": {
        "calendarResources": {"value": resources or []},
        "calendars": {"value": calendars},
        "calendarAcls": {"value": acls},
        "calendarAclsErrors": {"value": []},
    }}


def _issue(run_dir: Path, finding_id: str) -> dict[str, Any] | None:
    return next((item for item in _findings(run_dir) if item["id"] == finding_id), None)


def _coverage(run_dir: Path) -> list[dict[str, Any]]:
    lines = (run_dir / "index" / "coverage.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_two_calendars_sharing_an_id_report_the_collision_and_raise_the_domain_acl_finding_once(tmp_path: Path) -> None:
    calendars = [
        {"accessRole": "owner", "id": SHARED_ID, "summary": "Operations calendar one"},
        {"accessRole": "owner", "id": SHARED_ID, "summary": "Operations calendar two"},
    ]
    acls = [{"calendarId": SHARED_ID, **DOMAIN_READER}, {"calendarId": SHARED_ID, **DOMAIN_READER}]
    rc, run_dir = _run(tmp_path, _sample(**_calendar_posture(calendars, acls)))
    assert rc == 1
    _assert_valid_with_pack(tmp_path, run_dir)
    issue = _issue(run_dir, "google.collector_issue:google_calendar_posture:calendar-acls")
    assert issue is not None and issue["returned_value"]["objects"] == [SHARED_ID]
    assert [row["status"] for row in _coverage(run_dir) if row["name"] == f"calendarAcls:{SHARED_ID}"] == ["partial"]
    domain = [item for item in _findings(run_dir) if item["rule_id"] == "google.calendar_domain_acl"]
    assert len(domain) == 1 and domain[0]["returned_value"]["calendar"] == SHARED_ID
    assert len(_records(run_dir, "google_calendars")) == 2


def test_a_room_listed_as_a_resource_and_as_a_calendar_is_one_calendar(tmp_path: Path) -> None:
    resources = [{"resourceId": "room-1", "resourceEmail": SHARED_ID, "resourceName": "Board Room"}]
    calendars = [{"id": SHARED_ID, "summary": "Board Room"}]
    acls = [{"calendarId": SHARED_ID, **DOMAIN_READER}] * 2
    rc, run_dir = _run(tmp_path, _sample(**_calendar_posture(calendars, acls, resources)))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    assert _issue(run_dir, "google.collector_issue:google_calendar_posture:calendar-acls") is None
    assert [item["rule_id"] for item in _findings(run_dir)].count("google.calendar_domain_acl") == 1


def test_two_resources_with_different_resource_ids_sharing_an_address_are_a_collision() -> None:
    from auditex.google_workspace.normalize import shared_parent_rows

    resources = [{"resourceId": "room-1", "resourceEmail": SHARED_ID}, {"resourceId": "room-2", "resourceEmail": SHARED_ID}]
    rows = shared_parent_rows(_calendar_posture([{"id": SHARED_ID}], [], resources), [])
    assert [(row["collector"], row["name"], row["status"]) for row in rows] == [
        ("google_calendar_posture", f"calendarAcls:{SHARED_ID}", "partial")
    ]
    # Two reads of one resource (one resource id) are one calendar, whatever else differs.
    resources[1]["resourceId"] = "room-1"
    assert shared_parent_rows(_calendar_posture([], [], resources), []) == []


def test_a_replayed_calendar_and_acl_row_still_collapse_to_one_finding() -> None:
    from auditex.google_workspace.normalize import shared_parent_rows

    payloads = _calendar_posture(
        [{"id": SHARED_ID, "summary": "Only"}, {"id": SHARED_ID, "summary": "Only"}],
        [{"calendarId": SHARED_ID, **DOMAIN_READER}] * 3,
    )
    assert shared_parent_rows(payloads, []) == []
    snapshot = _snapshot(**payloads)
    assert len(snapshot["google_calendar_acls"]["records"]) == 1
    rules = [item["rule_id"] for item in build_google_findings(snapshot)]
    assert rules.count("google.calendar_domain_acl") == 1


def _group_sample(groups: list[dict[str, Any]]) -> dict[str, Any]:
    member = {"groupEmail": "team@example.com", "id": "m-1", "email": "guest@partner.test", "type": "USER"}
    setting = {"email": "team@example.com", "whoCanJoin": "ANYONE_CAN_JOIN"}
    sample = _sample(groups=groups)
    sample["google_directory"]["groupMembers"] = {"value": [member, dict(member)]}
    sample["google_groups_settings"] = {"groupSettings": {"value": [setting, dict(setting)]}}
    return sample


def test_two_groups_sharing_an_address_report_the_collision_and_raise_each_finding_once(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _group_sample([
        {"id": "g-1", "email": "team@example.com", "name": "Team one"},
        {"id": "g-2", "email": "team@example.com", "name": "Team two"},
    ]))
    assert rc == 1
    _assert_valid_with_pack(tmp_path, run_dir)
    for finding_id in ("google.collector_issue:google_directory:group-members",
                       "google.collector_issue:google_groups_settings:group-settings"):
        issue = _issue(run_dir, finding_id)
        assert issue is not None and issue["returned_value"]["objects"] == ["team@example.com"]
    rules = [item["rule_id"] for item in _findings(run_dir)]
    assert rules.count("google.group_anyone_can_join") == 1
    assert rules.count("google.group_external_member") == 1


def test_two_reads_of_one_group_with_different_member_counts_are_one_group(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _group_sample([
        {"id": "g-1", "email": "team@example.com", "name": "Team", "directMembersCount": "3"},
        {"id": "g-1", "email": "team@example.com", "name": "Team", "directMembersCount": "4"},
    ]))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    assert not [item for item in _findings(run_dir) if item["rule_id"] == "google.collector_issue"]
    rules = [item["rule_id"] for item in _findings(run_dir)]
    assert rules.count("google.group_anyone_can_join") == 1
    assert rules.count("google.group_external_member") == 1


def test_a_large_bucket_of_colliding_records_is_kept_apart_in_linear_time() -> None:
    import time

    from auditex.google_workspace.normalize import _distinct_record_keys

    # The review of GWS-R4 timed the old scan of every earlier digest under a key: 4,000 to 8,000 rows nearly
    # quadrupled. 30,000 rows took about 9 s with it and take well under a second with a set.
    records = [{"kind": "google_drive_file", "key": "google_drive_file:f", "id": "f", "n": n} for n in range(30_000)]
    started = time.perf_counter()
    kept = _distinct_record_keys("google_drive_files", records + records[:10])
    assert time.perf_counter() - started < 3.0
    assert len(kept) == len({row["key"] for row in kept}) == 30_000


def test_the_internal_domains_citation_does_not_follow_list_order() -> None:
    acls = [
        {"calendarId": "b@example.com", "id": "user:x@partner.test", "role": "reader",
         "scope": {"type": "user", "value": "x@partner.test"}},
        {"calendarId": "a@example.com", "id": "user:y@partner.test", "role": "reader",
         "scope": {"type": "user", "value": "y@partner.test"}},
    ]

    def cited(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        findings = build_google_findings(_snapshot(**_calendar_posture([], rows)))
        return next(item for item in findings if item["rule_id"] == "google.internal_domains_unknown")["evidence_refs"]

    assert cited(acls) == cited(acls[::-1])
    assert cited(acls)[0]["record_key"] == "google_calendar_acl:a@example.com:user:y@partner.test"
