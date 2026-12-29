"""Collisions and conflicting rows that must leave a read visibly incomplete, never complete or with one reason lost.

- GWS-R4 follow-up (CHECK-GWS-R4-REPAIR, 30 Nov 2026): a calendar or group id two parents share is a collision even when
  the read for that id already failed or came back partial for another reason. Both reasons are recorded: the failed
  read keeps its own row and the collision gets its own partial row. Only a row that already names the collision is not
  repeated.
- M365 (review of 5ec20cda): ``app_credentials.applicationCredentials`` is a provider-id read, so two different rows of
  one application make the read partial (``conflicting_rows``). Two role definition rows of one id that differ only in a
  field the normaliser never reads are a conflict too: the read is partial and the ``privileged_roles`` artefact is
  withheld, never dropped while coverage says complete.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pim_support import DEFINITIONS, snapshot
from test_privileged_roles import collect

from auditex.google_workspace.collectors import (
    SHARED_CALENDAR_ERROR,
    SHARED_GROUP_ERROR,
    SHARED_PARENT_ERROR_CLASS,
)
from auditex.google_workspace.normalize import shared_parent_rows
from azure_tenant_audit import normalize
from azure_tenant_audit.normalize import build_normalized_snapshot

SHARED_ID = "cal-1@example.com"
SHARED_GROUP = "team@example.com"
FORBIDDEN = {"error_class": "insufficient_permissions", "error": "Forbidden"}


def test_conflict_check_only_serializes_repeated_ids_and_compares_typed_values(monkeypatch: pytest.MonkeyPatch) -> None:
    serialize = normalize._row_content
    calls = []

    def recorded(row: dict[str, Any]) -> str:
        calls.append(row["id"])
        return serialize(row)

    monkeypatch.setattr(normalize, "_row_content", recorded)
    rows = [
        {"id": "unique", "enabled": True},
        {"id": "conflict", "enabled": True},
        {"id": "repeat", "enabled": False},
        {"id": "conflict", "enabled": 1},
        {"id": "repeat", "enabled": False, "@odata.type": "annotation"},
        {"id": "conflict", "enabled": True, "@odata.etag": "changed"},
    ]

    assert normalize._conflicting_row_counts(rows) == {"conflict": 2}
    assert calls == ["conflict", "conflict", "repeat", "repeat", "conflict"]
    calls.clear()
    assert normalize._conflicting_row_counts(rows[::-1]) == {"conflict": 2}
    assert sorted(calls) == ["conflict", "conflict", "conflict", "repeat", "repeat"]


def _calendars(*ids: str) -> dict[str, Any]:
    return {"google_calendar_posture": {
        "calendarResources": {"value": []},
        "calendars": {"value": [{"id": calendar_id, "summary": f"Calendar {n}"} for n, calendar_id in enumerate(ids)]},
        "calendarAcls": {"value": []},
        "calendarAclsErrors": {"value": []},
    }}


def _failed(collector: str, name: str, **extra: Any) -> dict[str, Any]:
    return {"collector": collector, "type": "google", "name": name, "status": "failed", "item_count": 0, **FORBIDDEN, **extra}


def test_a_failed_acl_read_of_a_shared_calendar_id_still_reports_the_collision() -> None:
    payloads = _calendars(SHARED_ID, SHARED_ID)
    failed = _failed("google_calendar_posture", f"calendarAcls:{SHARED_ID}")

    assert shared_parent_rows(payloads, [failed]) == [
        {
            "collector": "google_calendar_posture",
            "type": "derived",
            "name": f"calendarAcls:{SHARED_ID}",
            "status": "partial",
            "item_count": 0,
            "error_class": "malformed_response",
            "error": "Two or more calendars share this calendar id, so its ACL rows cannot be told apart.",
        }
    ]


def test_a_partial_member_read_of_a_shared_group_address_still_reports_the_collision() -> None:
    payloads = {"google_directory": {"groups": {"value": [
        {"id": "g-1", "email": SHARED_GROUP, "name": "Team one"},
        {"id": "g-2", "email": SHARED_GROUP, "name": "Team two"},
    ]}}}
    cut = {**_failed("google_directory", f"groupMembers:{SHARED_GROUP}"), "status": "partial", "error_class": "collection_limit"}

    rows = shared_parent_rows(payloads, [cut])

    assert [(row["name"], row["status"], row["error_class"], row["error"]) for row in rows] == [
        (f"groupMembers:{SHARED_GROUP}", "partial", "malformed_response",
         "Two or more Directory groups share this group address, so its members cannot be told apart."),
    ]


def test_a_row_the_collector_already_marked_as_the_collision_is_not_repeated() -> None:
    payloads = _calendars(SHARED_ID, SHARED_ID)
    marked = {
        "collector": "google_calendar_posture", "type": "google", "name": f"calendarAcls:{SHARED_ID}", "status": "partial",
        "item_count": 0, "error_class": SHARED_PARENT_ERROR_CLASS, "error": SHARED_CALENDAR_ERROR,
    }
    group_marked = {**marked, "collector": "google_directory", "name": f"groupMembers:{SHARED_GROUP}",
                    "error": SHARED_GROUP_ERROR.format(rows="members")}

    assert shared_parent_rows(payloads, [marked]) == []
    groups = {"google_directory": {"groups": {"value": [
        {"id": "g-1", "email": SHARED_GROUP}, {"id": "g-2", "email": SHARED_GROUP},
    ]}}}
    assert shared_parent_rows(groups, [group_marked]) == []


def test_an_offline_run_records_the_failed_read_and_the_collision_for_one_calendar_id(tmp_path: Path) -> None:
    from auditex.cli import verify_customer_pack, write_customer_pack
    from auditex.google_workspace.run import run_google_offline

    sample = {
        "google_directory": {
            "users": {"value": [{"id": "u-1", "primaryEmail": "admin@example.com", "isAdmin": True, "isEnforcedIn2Sv": True}]},
            "groups": {"value": []},
            "domains": {"value": [{"domainName": "example.com", "verified": True, "isPrimary": True}]},
        },
        **_calendars(SHARED_ID, SHARED_ID),
    }
    sample["google_calendar_posture"][f"calendarAcls:{SHARED_ID}"] = {"value": [], **FORBIDDEN}
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")

    rc = run_google_offline(
        sample_path=sample_path, out=tmp_path / "out", tenant_name="Example", run_name="nc",
        domain="example.com", customer_id=None,
    )
    run_dir = tmp_path / "out" / "Example-nc"

    assert rc == 1
    lines = (run_dir / "index" / "coverage.jsonl").read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines if line.strip()]
    assert sorted(
        (row["status"], row["error_class"], row["error"]) for row in rows if row.get("name") == f"calendarAcls:{SHARED_ID}"
    ) == [
        ("failed", "insufficient_permissions", "Forbidden"),
        ("partial", "malformed_response",
         "Two or more calendars share this calendar id, so its ACL rows cannot be told apart."),
    ]
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]
    write_customer_pack(str(run_dir), str(tmp_path / "pack"))
    assert verify_customer_pack(str(tmp_path / "pack"))["valid"] is True


def _app(**extra: Any) -> dict[str, Any]:
    return {"id": "app-1", "display_name": "Payroll", "app_id": "a1", "password_credentials": [], "key_credentials": [], **extra}


def test_two_different_application_credential_rows_of_one_application_make_the_read_partial() -> None:
    normalized = build_normalized_snapshot(
        tenant_name="acme", run_id="r", coverage_rows=[],
        collector_payloads={"app_credentials": {"applicationCredentials": {"value": [
            _app(), _app(display_name="Payroll (old)"),
        ]}}},
    )

    report = next(row for row in normalized["normalization_coverage"]["records"]
                  if row["source"] == "app_credentials.applicationCredentials")
    assert (report["complete"], report["status"]) == (False, "partial")
    assert report["issues"] == [{"code": "conflicting_rows", "field": "id", "conflicting_ids": 1, "conflicting_rows": 2}]
    assert normalized["snapshot"]["normalization_complete"] is False
    assert "app_credentials.applicationCredentials" in normalized["snapshot"]["normalization_incomplete_sections"]
    # A plain repeat of one row is the same evidence: no conflict, the read stays complete.
    repeat = build_normalized_snapshot(
        tenant_name="acme", run_id="r", coverage_rows=[],
        collector_payloads={"app_credentials": {"applicationCredentials": {"value": [_app(), _app()]}}},
    )
    assert repeat["snapshot"]["normalization_complete"] is True


def test_a_role_definition_repeat_differing_only_in_an_unread_field_withholds_the_artefact_as_incomplete() -> None:
    definitions = [*DEFINITIONS, {**DEFINITIONS[0], "isBuiltIn": False}]

    normalized = snapshot(collect(), definitions=definitions)

    assert "privileged_roles" not in normalized
    report = next(row for row in normalized["normalization_coverage"]["records"] if row["source"] == "identity.roleDefinitions")
    assert (report["complete"], report["status"]) == (False, "partial")
    assert report["issues"] == [{"code": "conflicting_rows", "field": "id", "conflicting_ids": 1, "conflicting_rows": 2}]
    assert normalized["snapshot"]["normalization_complete"] is False
    assert normalized["snapshot"]["normalization_incomplete_sections"] == ["identity.roleDefinitions"]
