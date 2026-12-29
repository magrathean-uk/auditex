"""Google collection does its repeated work once, with the same requests, rows and markers as before."""
from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from auditex.google_workspace import collectors
from auditex.google_workspace.collectors import (
    UNREADABLE_MAILBOX,
    GoogleCalendarPostureCollector,
    GooglePoliciesCollector,
    mark_incomplete_sections,
)
from azure_tenant_audit.value_rules.gws import catalogue as gws_catalogue


class _Calendars:
    """A calendar list and a resource list that repeat ids, within each list and between the two."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def list_calendar_resources(self, *, top: int | None = None) -> list[dict[str, Any]]:
        return [{"resourceEmail": "room-2@example.com"}, {"resourceId": "z-desk"}, {"resourceEmail": "team@example.com"}, {},
                {"resourceEmail": "room-2@example.com"}]

    def list_calendar_list(self, *, top: int | None = None) -> list[dict[str, Any]]:
        return [{"id": "team@example.com"}, {"id": "ann@example.com"}, {"id": ""}, {"id": "ann@example.com"}, {}, {"id": "Ann@example.com"}]

    def list_calendar_acl(self, calendar_id: str, *, top: int | None = None) -> list[dict[str, Any]]:
        self.asked.append(calendar_id)
        return [{"id": "user:bo@example.com", "role": "reader"}]


ORDER = ["team@example.com", "ann@example.com", "Ann@example.com", "room-2@example.com", "z-desk"]


@pytest.mark.parametrize(("top", "asked", "total"), [
    (None, ORDER, None),
    # The limit cuts each source list first, then the calendars found in the two.
    (5, ["team@example.com", "ann@example.com", "room-2@example.com", "z-desk"], None),
    (3, ["team@example.com", "ann@example.com", "room-2@example.com"], 4),
    (1, ["team@example.com"], 2),
])
def test_each_calendar_is_read_once_in_the_order_it_was_listed(top: int | None, asked: list[str], total: int | None) -> None:
    client = _Calendars()

    result = GoogleCalendarPostureCollector().run({"client": client, "top": top})

    assert client.asked == asked
    assert [row["calendarId"] for row in result.payload["calendarAcls"]["value"]] == asked
    fanout = [(row["fanout_total"], row["fanout_limit"]) for row in result.coverage if row["name"] == "calendarAclsFanout"]
    assert fanout == ([] if total is None else [(total, top)])


def _read(name: str, status: str = "partial") -> dict[str, Any]:
    return {"collector": "google_gmail_settings", "name": name, "status": status, "error_class": "forbidden"}


@pytest.mark.parametrize(("name", "rows", "marked"), [
    ("mailboxSettings:ada@example.com", [{"userEmail": "ada@example.com", "filters_error": {"error_class": "forbidden"}}], False),
    ("mailboxSettings:ada@example.com", [{"userEmail": "ada@example.com"}, {"userEmail": "ada@example.com"}], False),
    ("mailboxSettings:ada@example.com", [{"userEmail": "Ada@example.com"}], True),  # another spelling is another mailbox
    ("mailboxSettings:ada@example.com", [], True),
    ("mailboxSettings:ada@example.com", [{"userEmail": UNREADABLE_MAILBOX}], True),
    ("mailboxSettings:ada@example.com", [None, "ada@example.com", {}, {"userEmail": ["ada@example.com"]}, {"userEmail": None}], True),
    ("mailboxSettings:unknown", [{"userEmail": UNREADABLE_MAILBOX}], False),
    ("mailboxSettings:unknown", [{"userEmail": "ada@example.com"}], True),
    ("mailboxSettings", [{"userEmail": "ada@example.com"}], True),  # the whole read, and no single mailbox
    ("users", [{"userEmail": "ada@example.com"}], True),
])
def test_only_a_mailbox_without_a_row_marks_the_section(name: str, rows: list[Any], marked: bool) -> None:
    payload = {"mailboxSettings": {"value": rows}}
    before = copy.deepcopy(payload)

    out = mark_incomplete_sections("google_gmail_settings", payload, [_read("mailboxSettings:zed@example.com", "ok"), _read(name)])

    assert payload == before
    section = {"value": rows, "status": "partial", "error_class": "forbidden",
               "error": "mailboxSettings: a read of this list failed or could not be read in full (forbidden)."}
    assert out == ({"mailboxSettings": section} if marked else before)


def test_the_mailbox_rows_are_indexed_once_and_only_when_a_read_has_a_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    indexed: list[Any] = []
    build = collectors._kept_mailboxes
    monkeypatch.setattr(collectors, "_kept_mailboxes", lambda payload: indexed.append(payload) or build(payload))
    names = [f"mailboxSettings:user{number}@example.com" for number in range(20)]
    payload = {"mailboxSettings": {"value": [{"userEmail": name.partition(":")[2]} for name in names]}}

    assert mark_incomplete_sections("google_gmail_settings", payload, [_read(name, "ok") for name in names]) == payload
    assert indexed == []
    assert mark_incomplete_sections("google_gmail_settings", payload, [_read(name) for name in names]) == payload
    assert len(indexed) == 1


def test_the_two_policy_sections_share_nothing_with_each_other_or_the_reply() -> None:
    policy = {
        "name": "policies/raw-id", "customer": "customers/C0example", "type": "ADMIN", "displayName": "Free text",
        "policyQuery": {"orgUnit": "orgUnits/root", "sortOrder": 1, "query": "entity.org_units.exists(...)"},
        "setting": {"type": "settings/security.two_step_verification_enforcement", "value": {"enforcedFrom": "2026-01-01T00:00:00Z"}},
    }
    gmail = {**policy, "setting": {"type": "settings/gmail.auto_forwarding", "value": {"enableAutoForwarding": False}}}
    reply = [policy, copy.deepcopy(policy), gmail]
    before = copy.deepcopy(reply)

    class _Client:
        def list_policies(self) -> list[dict[str, Any]]:
            return reply

    result = GooglePoliciesCollector().run({"client": _Client()})

    two_step, settings = (result.payload[name]["value"] for name in ("twoStepVerificationPolicies", "policySettings"))
    assert (result.status, result.item_count, len(two_step), len(settings)) == ("ok", 3, 2, 3)
    assert two_step == settings[:2] and two_step[0] == two_step[1]
    assert not [text for text in ("raw-id", "C0example", "Free text") if text in json.dumps(result.payload)]
    kept = copy.deepcopy(settings)
    two_step[0]["setting"]["value"].clear()
    two_step[0]["policyQuery"].clear()
    two_step.pop()
    assert settings == kept and reply == before


def test_the_cells_of_a_rule_are_its_own_and_keep_their_order() -> None:
    policies = gws_catalogue.catalogue.__wrapped__()["policies"]
    shipped = gws_catalogue.catalogue()["policies"]
    assert json.dumps(policies) == json.dumps(shipped)

    (first, second) = [row for row in policies.values() if row["kind"] == "gws_dns"][:2]
    cell = next(iter(first["cells"]))
    kept = copy.deepcopy(second["cells"][cell])
    first["cells"][cell]["reason_texts"].append("added by the test")
    first["cells"][cell]["cited"].clear()
    assert second["cells"][cell] == kept
    assert "added by the test" not in json.dumps(gws_catalogue.catalogue())
