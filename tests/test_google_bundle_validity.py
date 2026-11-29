"""GWS-R2: an offline Google Workspace run never exits 0 with a bundle that fails its contract validation.

Round 1 of the Google Workspace attack loop found offline runs that wrote ``overall_status: ok`` and exited 0 while
``validation.json`` said invalid, so ``report customer-pack`` refused the run. The triggers were a repeated Google id
(users, groups, Drive files), a Drive file with two ``anyone`` permissions under one rule, a lone UTF-16 surrogate in
an id or address, and two unreadable mailbox addresses in one sample. Each now gives a valid bundle and a customer
pack; anything that still invalidates a bundle makes the run exit 1, never 0.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from auditex.google_workspace.findings import build_google_findings
from auditex.google_workspace.normalize import build_google_normalized_snapshot

LINK_WRITER = {"id": "p1", "type": "anyone", "role": "writer", "allowFileDiscovery": True}
LINK_READER = {"id": "p2", "type": "anyone", "role": "reader", "allowFileDiscovery": True}


def _sample(**directory: Any) -> dict[str, Any]:
    users = directory.pop("users", [
        {"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True},
        {"id": "u-2", "primaryEmail": "user@example.com", "isEnrolledIn2Sv": True},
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
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    users = _records(run_dir, "google_users")
    # Both users are kept; the second is told apart by a ~2 suffix on its key and id.
    assert [(row["key"], row["id"], row["primary_email"]) for row in users] == [
        ("google_user:u-1", "u-1", "admin@example.com"),
        ("google_user:u-1~2", "u-1~2", "other@example.com"),
    ]
    ids = [item["id"] for item in _findings(run_dir)]
    assert len(ids) == len(set(ids))


def test_a_repeated_group_id_gives_a_valid_bundle_and_a_customer_pack(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _sample(groups=[
        {"id": "g-1", "email": "all@example.com", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"},
        {"id": "g-1", "email": "sales@example.com", "name": "Sales", "whoCanJoin": "ANYONE_CAN_JOIN"},
    ]))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    assert [row["key"] for row in _records(run_dir, "google_groups")] == ["google_group:g-1", "google_group:g-1~2"]


def test_a_repeated_drive_file_id_gives_a_valid_bundle_and_a_customer_pack(tmp_path: Path) -> None:
    files = [
        {"id": "file-1", "name": "Plan", "owners": [{"emailAddress": "admin@example.com"}], "permissions": [LINK_READER]},
        {"id": "file-1", "name": "Budget", "owners": [{"emailAddress": "admin@example.com"}], "permissions": [LINK_READER]},
    ]
    rc, run_dir = _run(tmp_path, _sample(google_drive_posture={"driveFiles": {"value": files}}))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    public = sorted(item["id"] for item in _findings(run_dir) if item["rule_id"] == "google.drive_public_discoverable")
    assert public == ["google.drive_public_discoverable:file-1", "google.drive_public_discoverable:file-1~2"]


def test_a_suffix_never_lands_on_a_later_record_that_already_holds_it(tmp_path: Path) -> None:
    rc, run_dir = _run(tmp_path, _sample(groups=[
        {"id": "g-1", "email": "a@example.com"},
        {"id": "g-1", "email": "b@example.com"},
        {"id": "g-1~2", "email": "c@example.com"},
    ]))
    assert rc == 0
    _assert_valid_with_pack(tmp_path, run_dir)
    keys = [row["key"] for row in _records(run_dir, "google_groups")]
    assert keys == ["google_group:g-1", "google_group:g-1~3", "google_group:g-1~2"]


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
    groups = [{"id": "g-1", "email": "all@example.com", "name": "All", "whoCanJoin": "ANYONE_CAN_JOIN"}]
    extra: dict[str, Any] = {}
    if where == "group_email":
        groups[0]["email"] = f"This{lone} check is met."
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
    # Ids, record keys, finding ids and evidence refs all carry the one repaired form, never the raw escape.
    assert all("\\udbff" not in path.read_text(encoding="utf-8") for path in run_dir.rglob("*.json"))


def test_two_unreadable_mailbox_addresses_give_each_its_own_placeholder_and_a_valid_bundle(tmp_path: Path) -> None:
    mailboxes = [
        {"userEmail": "not an address", "autoForwarding": {"enabled": False}},
        {"userEmail": "also\u0000bad", "autoForwarding": {"enabled": False}},
        {"userEmail": "admin@example.com", "autoForwarding": {"enabled": False}},
    ]
    rc, run_dir = _run(tmp_path, _sample(google_gmail_settings={"mailboxSettings": {"value": mailboxes}}))
    assert rc in {0, 1}
    _assert_valid_with_pack(tmp_path, run_dir)
    records = _records(run_dir, "google_mailbox_settings")
    keys = [row["key"] for row in records]
    assert len(keys) == len(set(keys)) == 3
    unreadable = [row for row in records if row.get("mail_service") == "unreadable"]
    assert [row["id"] for row in unreadable] == ["redacted:mailbox:unreadable-1", "redacted:mailbox:unreadable-2"]
    # The placeholder never carries the unreadable text itself.
    assert {row["user_email"] for row in unreadable} == {"redacted:mailbox"}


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
