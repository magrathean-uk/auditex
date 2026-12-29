"""An inbox rule that moves mail names its folder by an ID. Reading the folder needs a permission that is optional; without
it one such rule left every mailbox check of the tenant open, those that do not need the folder included."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph, load, run_collectors

REFUSED = (403, "Access is denied.")
HIDE = "mailbox_forwarding.hide_from_user"
FORWARD = "mailbox_forwarding.external_inbox_rule"


def _rule(name: str = "Suppliers", enabled: bool = True, **actions: Any) -> dict[str, Any]:
    return {"id": f"rule-{name}", "displayName": name, "sequence": 1, "isEnabled": enabled, "conditions": {}, "actions": actions}


MOVE = {"moveToFolder": "AAMkAGFolderId="}
OUT = {"forwardTo": [{"emailAddress": {"address": "x@outside.example"}}]}


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *rules: dict[str, Any], errors: dict[str, Any] | None = None,
    objects: dict[str, Any] | None = None, others: tuple[dict[str, Any], ...] = (),
) -> tuple[int, Path, dict[str, Any]]:
    """``rules`` are those of the first mailbox, ``others`` those of the second."""
    users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member"} for n in range(2)]
    lists = {"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}],
             "/users/u0/mailFolders/inbox/messageRules": list(rules), "/users/u1/mailFolders/inbox/messageRules": list(others)}
    objects = {**{f"/users/u{n}/mailboxSettings": {"timeZone": "UTC"} for n in range(2)}, **(objects or {})}
    errors = {key: value for key, value in {"/users/u0/mailFolders": REFUSED, **(errors or {})}.items() if value}
    fake = FakeGraph(lists=lists, objects=objects, errors=errors)
    code, run_dir = run_collectors(monkeypatch, tmp_path, fake, "mailbox_forwarding")
    pack = load(run_dir, "reports/report-pack.json")
    alignment = pack.get("baseline_alignment") or pack["summary"]["baseline_alignment"]
    rows = {rule["rule_id"]: rule for framework in alignment["frameworks"].values() for control in framework["controls"]
            for rule in control["rule_statuses"]}
    return code, run_dir, rows


def test_a_folder_that_was_not_read_leaves_only_the_hiding_check_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code, run_dir, rules = _run(tmp_path, monkeypatch, _rule(**MOVE))
    assert (rules[HIDE]["status"], rules[HIDE]["reason"]) == ("not_assessed", "inbox_rule_folder_not_read:1")
    assert rules[FORWARD]["status"] == "pass"
    assert code == 0 and load(run_dir, "run-manifest.json")["overall_status"] == "ok"
    gap = load(run_dir, "run-manifest.json")["coverage_gaps"][0]
    assert gap["scope"] == "section" and "u0" not in gap["message"]
    assert [(row["section"], row["status"], row["reason"], row["error_classes"]) for row in gap["section_gaps"]] == [
        ("mailFolders", "failed", "mail_folder_permission_not_granted", ["insufficient_permissions"])]
    assert "Mail.ReadBasic.All" in (run_dir / "summary.md").read_text(encoding="utf-8")


def test_a_rule_that_forwards_is_found_beside_one_whose_folder_is_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, _, rules = _run(tmp_path, monkeypatch, _rule(**MOVE), _rule("Out", **OUT))
    assert rules[FORWARD]["status"] == "fail" and rules[HIDE]["status"] == "not_assessed"


def test_a_switched_off_rule_leaves_nothing_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, _, rules = _run(tmp_path, monkeypatch, _rule(enabled=False, **MOVE))
    assert rules[HIDE]["status"] == "pass"


@pytest.mark.parametrize(("path", "answer"), [
    ("/users/u1/mailFolders/inbox/messageRules", REFUSED), ("/users/u1/mailboxSettings", REFUSED), ("/domains", REFUSED), ("/users", REFUSED),
])
def test_every_other_gap_still_leaves_all_of_them_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str, answer: Any) -> None:
    code, _, rules = _run(tmp_path, monkeypatch, _rule(**MOVE), errors={path: answer})
    assert code == 1
    assert {rules[HIDE]["status"], rules[FORWARD]["status"]} == {"not_assessed"}
    assert rules[FORWARD]["reason"] == "collector_not_complete:mailbox_forwarding"


@pytest.mark.parametrize(("rule", "forward_and_hide"), [
    (_rule(**MOVE), None),
    (_rule(**MOVE, **OUT), "hide_state_unknown"),
])
def test_the_breach_signals_stay_open_where_they_need_the_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rule: dict[str, Any], forward_and_hide: str | None,
) -> None:
    from azure_tenant_audit.breach.mail import FORWARD_AND_HIDE, gaps

    _, run_dir, _ = _run(tmp_path, monkeypatch, rule)
    snapshot = {"inbox_rule_objects": load(run_dir, "normalized/inbox_rule_objects.json")}
    assert gaps(snapshot).get(FORWARD_AND_HIDE) == forward_and_hide


def test_a_security_sender_rule_stays_open_without_the_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from azure_tenant_audit.breach.mail import (
        DELETES_SECURITY_SENDER,
        security_sender_coverage,
    )

    rule = {**_rule(**MOVE), "conditions": {"senderContains": ["microsoft.com"]}}
    _, run_dir, _ = _run(tmp_path, monkeypatch, rule)
    snapshot = {name: load(run_dir, f"normalized/{name}.json") for name in ("inbox_rule_objects", "normalization_coverage")}
    assert security_sender_coverage(snapshot, now=None, window_days=30)[0] == {DELETES_SECURITY_SENDER: "inbox_rule_security_sender_unreadable"}


@pytest.mark.parametrize(("actions", "rule_id"), [(OUT, FORWARD), ({"delete": True}, HIDE)])
@pytest.mark.parametrize("state", [None, "yes"])
def test_a_rule_without_a_readable_switch_is_never_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, actions: dict[str, Any], rule_id: str, state: Any,
) -> None:
    _, _, rules = _run(tmp_path, monkeypatch, {**_rule(**actions), "isEnabled": state})
    assert (rules[rule_id]["status"], rules[rule_id].get("reason")) == ("not_assessed", "inbox_rule_state_not_read:1")
    other = HIDE if rule_id == FORWARD else FORWARD
    assert rules[other]["status"] == "pass"


def test_folders_that_failed_for_another_reason_are_one_gap_as_well(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    move = [_rule(**MOVE)]
    broken = {f"/users/u{n}/mailFolders": (500, "Service unavailable") for n in range(2)}
    users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member"} for n in range(2)]
    fake = FakeGraph(
        lists={"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}],
               **{f"/users/u{n}/mailFolders/inbox/messageRules": move for n in range(2)}},
        objects={f"/users/u{n}/mailboxSettings": {"timeZone": "UTC"} for n in range(2)}, errors=broken)
    code, run_dir = run_collectors(monkeypatch, tmp_path, fake, "mailbox_forwarding")
    (gap,) = load(run_dir, "run-manifest.json")["coverage_gaps"][0]["section_gaps"]
    assert (code, gap["section"], gap["reason"]) == (0, "mailFolders", "read_failed")


def _breach(run_dir: Path, transport_rules: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
    """The mail signal of a run, with a complete Exchange read beside it."""
    from azure_tenant_audit.breach.report import build_breach_sweep

    snapshot = {
        "inbox_rule_objects": load(run_dir, "normalized/inbox_rule_objects.json") or {"records": []},
        "exchange_policy_objects": {"records": [{"source_name": "transportRules", **rule} for rule in transport_rules]},
        "normalization_coverage": {"records": [
            {"source": f"exchange_policy.{name}", "collection_status": "collected", "complete": True} for name in ("transportRules", "acceptedDomains")]},
    }
    ledger = [*load(run_dir, "normalized/coverage_ledger.json")["records"], {"collector": "exchange_policy", "coverage_status": "complete"}]
    block = build_breach_sweep(provider="m365", findings=load(run_dir, "findings/findings.json") or [], normalized_snapshot=snapshot, coverage_ledger=ledger)
    return next(row for row in block["signals"] if row["id"] == "m365.mail_forwarding_rule")


@pytest.mark.parametrize(("rule", "status", "limit"), [
    # Whether it hides mail is open, so the signal on forwarding and hiding rules is not clear.
    (_rule(**MOVE), "partial", f"{HIDE}:inbox_rule_folder_not_read:1"),
    ({**_rule(**OUT), "isEnabled": None}, "partial", f"{FORWARD}:inbox_rule_state_not_read:1"),
    (_rule(enabled=False, **MOVE), "clear", None),
    (_rule(moveToFolder="Projects"), "partial", f"{HIDE}:inbox_rule_folder_not_read:1"),
    (_rule(markAsRead=True), "clear", None),
])
def test_the_mail_signal_is_clear_only_when_nothing_is_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rule: dict[str, Any], status: str, limit: str | None,
) -> None:
    _, run_dir, _ = _run(tmp_path, monkeypatch, rule)
    signal = _breach(run_dir)
    assert signal["status"] == status
    assert limit is None or limit in signal["limits"]


def test_a_transport_rule_without_its_recipients_leaves_the_mail_signal_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Its rule decides the signal, and read not assessed beside a clear signal."""
    _, run_dir, _ = _run(tmp_path, monkeypatch, _rule(markAsRead=True))
    signal = _breach(run_dir, ({"id": "t", "state": "Enabled", "mode": "Enforce", "recipient_actions_read": []},))
    assert (signal["status"], signal["reason"]) == ("partial", "transport_rule_recipients_not_returned")


@pytest.mark.parametrize("actions", [{**MOVE, **OUT}, {"delete": True, **OUT}])
def test_a_breach_check_never_passes_on_a_rule_without_a_readable_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, actions: dict[str, Any],
) -> None:
    from azure_tenant_audit.breach.mail import FORWARD_AND_HIDE, OBSCURE_NAME, gaps

    for state, reason in ((None, "inbox_rule_state_not_read"), (False, None)):
        _, run_dir, _ = _run(tmp_path / str(state), monkeypatch, {**_rule(".", **actions), "isEnabled": state})
        found = gaps({"inbox_rule_objects": load(run_dir, "normalized/inbox_rule_objects.json")})
        assert (found.get(FORWARD_AND_HIDE), found.get(OBSCURE_NAME)) == (reason, reason)


def test_only_a_refusal_is_called_a_missing_permission(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, run_dir, _ = _run(tmp_path, monkeypatch, _rule(**MOVE), errors={"/users/u0/mailFolders": (401, "token expired")})
    (gap,) = load(run_dir, "run-manifest.json")["coverage_gaps"][0]["section_gaps"]
    assert (gap["section"], gap["reason"]) == ("mailFolders", "read_failed")
    assert "Mail.ReadBasic.All" not in (run_dir / "summary.md").read_text(encoding="utf-8")


def _compare(left: Path, right: Path) -> dict[str, dict[str, str | None]]:
    from auditex.compare import compare_runs

    delta = compare_runs([left, right])["adjacent_diffs"][0]["finding_delta"]
    return {name: {row["id"]: row.get("reason") for row in delta[name]} for name in ("new", "newly_assessed", "resolved", "not_reassessed")}


def test_a_folder_that_is_still_refused_is_not_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The first run is partial for another mailbox, so it raises a finding on each refused read."""
    _, left, _ = _run(tmp_path / "a", monkeypatch, _rule(**MOVE), errors={"/users/u1/mailboxSettings": (500, "Service unavailable")})
    _, right, _ = _run(tmp_path / "b", monkeypatch, _rule(**MOVE))
    changes = _compare(left, right)
    assert changes["not_reassessed"]["mailbox_forwarding:mailFolders:u0"] == "section_gap:mail_folder_permission_not_granted"
    assert "mailbox_forwarding:mailboxSettings:u1" in changes["resolved"]


def test_a_rule_whose_folder_becomes_known_is_newly_assessed_not_new(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from azure_tenant_audit.breach.mail import FORWARD_AND_HIDE

    folders = {"value": [{"id": MOVE["moveToFolder"], "displayName": "RSS Feeds"}]}
    _, left, _ = _run(tmp_path / "a", monkeypatch, _rule(**MOVE, **OUT))
    _, right, _ = _run(tmp_path / "b", monkeypatch, _rule(**MOVE, **OUT), errors={"/users/u0/mailFolders": None}, objects={"/users/u0/mailFolders": folders})
    changes = _compare(left, right)
    assert not changes["new"]
    assert changes["newly_assessed"][next(key for key in changes["newly_assessed"] if key.endswith("forward_and_hide"))] == "rule_inputs:hide_state_unknown"
    assert any(row["rule_id"] == FORWARD_AND_HIDE for row in load(right, "findings/findings.json"))


# ---- A comparison judges a finding on an inbox rule by that rule, not by what is unknown elsewhere in the tenant --------

ATTACK = _rule(".", delete=True, **OUT)


def test_a_new_rule_is_new_whatever_another_mailbox_leaves_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, left, _ = _run(tmp_path / "a", monkeypatch, _rule(**MOVE, **OUT))
    _, right, _ = _run(tmp_path / "b", monkeypatch, _rule(**MOVE, **OUT), others=(ATTACK,))
    changes = _compare(left, right)
    assert {key.rpartition(":")[2] for key in changes["new"]} == {"external_forward", "hide_from_user", "forward_and_hide", "obscure_name"}
    assert not changes["newly_assessed"]


def test_a_rule_that_is_gone_is_resolved_whatever_another_mailbox_leaves_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, left, _ = _run(tmp_path / "a", monkeypatch, _rule(**MOVE, **OUT), others=(ATTACK,))
    for name, rules in (("deleted", ()), ("switched off", ({**ATTACK, "isEnabled": False},))):
        _, right, _ = _run(tmp_path / name, monkeypatch, _rule(**MOVE, **OUT), others=rules)
        changes = _compare(left, right)
        assert {key.rpartition(":")[2] for key in changes["resolved"]} == {"external_forward", "hide_from_user", "forward_and_hide", "obscure_name"}
        assert not changes["not_reassessed"], name


def test_a_rule_that_cannot_be_judged_any_more_is_not_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, left, _ = _run(tmp_path / "a", monkeypatch, others=(ATTACK,))
    _, right, _ = _run(tmp_path / "b", monkeypatch, others=({**ATTACK, "isEnabled": None},))
    changes = _compare(left, right)
    assert not changes["resolved"]
    assert {key.rpartition(":")[2]: reason for key, reason in changes["not_reassessed"].items()} == dict.fromkeys(
        ("external_forward", "hide_from_user"), "rule_inputs:inbox_rule_state_not_read:1") | dict.fromkeys(
        ("forward_and_hide", "obscure_name"), "rule_inputs:inbox_rule_state_not_read")


def test_a_breach_finding_is_new_although_the_baseline_looked_back_a_shorter_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A tenant without Entra P1 keeps its audit log for seven days. That stops no finding from being raised."""
    from datetime import UTC, datetime, timedelta

    def run(name: str, *secrets: dict[str, Any]) -> Path:
        app = {"id": "11111111-1111-1111-1111-111111111111", "appId": "22222222-2222-2222-2222-222222222222", "displayName": "Payroll",
               "signInAudience": "AzureADMyOrg", "passwordCredentials": list(secrets), "keyCredentials": [], "createdDateTime": "2024-01-01T00:00:00Z"}
        plan = {"skuPartNumber": "O365_BUSINESS_ESSENTIALS", "capabilityStatus": "Enabled",
                "servicePlans": [{"servicePlanName": "EXCHANGE_S_STANDARD", "provisioningStatus": "Success"}]}
        fake = FakeGraph(lists={
            "/applications": [app], "/servicePrincipals": [], "/subscribedSkus": [plan], "/users": [],
            f"/applications/{app['id']}/owners": [{"id": "44444444-4444-4444-4444-444444444444"}],
            f"/applications/{app['id']}/federatedIdentityCredentials": []})
        return run_collectors(monkeypatch, tmp_path / name, fake, "app_credentials,security")[1]

    now = datetime.now(UTC)
    changes = _compare(run("a"), run("b", {
        "keyId": "33333333-3333-3333-3333-333333333333", "displayName": "x",
        "startDateTime": (now - timedelta(minutes=5)).isoformat(), "endDateTime": (now + timedelta(days=90)).isoformat()}))
    assert [key for key in changes["new"] if key.startswith("breach:app_credential_added")]


def test_a_read_that_is_still_cut_is_not_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The finding names the row of the cut (``<section>Fanout``), the manifest its section."""
    def run(name: str, errors: dict[str, Any]) -> Path:
        path = "/deviceManagement/deviceConfigurations"
        profiles = [{"id": f"c{n}", "displayName": f"C{n}", "@odata.type": "#microsoft.graph.windows10GeneralConfiguration"} for n in range(12)]
        target = {"target": {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}}
        fake = FakeGraph(lists={path: profiles, **{f"{path}/c{n}/assignments": [{"id": f"a{n}", **target}] for n in range(12)}}, errors=errors)
        return run_collectors(monkeypatch, tmp_path / name, fake, "intune_depth")[1]

    changes = _compare(run("a", {"beta:/deviceManagement/deviceManagementScripts": (500, "Service unavailable")}), run("b", {}))
    assert changes["not_reassessed"]["intune_depth:deviceConfigurationAssignmentsFanout"] == "section_gap:fanout_limit"
    assert "intune_depth:deviceManagementScripts" in changes["resolved"]


ALL_FOUR = {"external_forward", "hide_from_user", "forward_and_hide", "obscure_name"}


def _kinds(rows: dict[str, str | None]) -> dict[str, str | None]:
    return {key.rpartition(":")[2]: reason for key, reason in rows.items()}


@pytest.mark.parametrize("case", ["no licence", "no mail address"])
def test_a_rule_in_a_mailbox_that_was_not_read_is_not_resolved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    """Exchange keeps the rules of a mailbox without a licence, and they work again when the licence is back."""
    answered = FakeGraph.get_batch

    def get_batch(self: FakeGraph, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        answers = answered(self, requests)
        for answer in answers:
            if answer["status"] == 404:
                answer["body"]["error"]["code"] = "MailboxNotEnabledForRESTAPI"
        return answers

    monkeypatch.setattr(FakeGraph, "get_batch", get_batch)

    def run(name: str, readable: bool) -> Path:
        users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member",
                  "accountEnabled": True} for n in range(2)]
        errors = {}
        if not readable and case == "no licence":
            errors = {"/users/u1/mailFolders/inbox/messageRules": (404, "The mailbox is inactive."), "/users/u1/mailboxSettings": (404, "The mailbox is inactive.")}
        elif not readable:
            users[1]["mail"] = None
        fake = FakeGraph(
            lists={"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}],
                   "/users/u0/mailFolders/inbox/messageRules": [], "/users/u1/mailFolders/inbox/messageRules": [ATTACK]},
            objects={f"/users/u{n}/mailboxSettings": {"timeZone": "UTC"} for n in range(2)}, errors=errors)
        return run_collectors(monkeypatch, tmp_path / name, fake, "mailbox_forwarding,identity")[1]

    before, without, back = run("a", True), run("b", False), run("c", True)
    gone = _compare(before, without)
    assert not ALL_FOUR & set(_kinds(gone["resolved"]))
    assert {kind: _kinds(gone["not_reassessed"])[kind] for kind in ALL_FOUR} == dict.fromkeys(ALL_FOUR, "rule_inputs:mailbox_not_read")
    returned = _compare(without, back)
    assert {kind: _kinds(returned["newly_assessed"])[kind] for kind in ALL_FOUR} == dict.fromkeys(ALL_FOUR, "rule_inputs:mailbox_not_read")


def test_a_rule_whose_recipient_became_unknown_is_not_resolved() -> None:
    from azure_tenant_audit.breach.mail import FORWARD_AND_HIDE, gaps

    rule = {"user_id": "u", "rule_id": "r", "display_name": "Bills", "is_enabled": True, "delete_action": True, "forwards_externally_state": "unknown"}
    assert gaps({"inbox_rule_objects": {"records": [rule]}}) == {FORWARD_AND_HIDE: "inbox_rule_recipient_not_read"}
    assert gaps({"inbox_rule_objects": {"records": [{**rule, "is_enabled": False}]}}) == {}


def test_a_finding_is_matched_to_its_own_rule_exactly() -> None:
    from auditex.compare import _own_inbox_rule_only

    def own(finding_id: str) -> list[str]:
        rows = [{"user_id": user, "rule_id": rule} for user, rule in (("u1", "a"), ("u1", "a:b"), ("u11", "a"), ("U2", "a"))]
        narrowed = _own_inbox_rule_only({"id": finding_id, "rule_id": HIDE}, {"inbox_rule_objects": {"records": rows}})
        return [f"{row['user_id']}/{row['rule_id']}" for row in narrowed["inbox_rule_objects"]["records"]]

    assert own("mailbox_forwarding:u1:a:hide_from_user") == ["u1/a"]
    assert own("mailbox_forwarding:u1:a:b:hide_from_user") == ["u1/a:b"]
    assert own("mailbox_forwarding:u2:a:hide_from_user") == ["U2/a"]
    assert own("mailbox_forwarding:u1:A:hide_from_user") == []


def test_inbox_rule_lookup_keeps_one_scan_for_the_first_rule_and_indexes_later_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from auditex import compare
    from auditex.run_bundle import RunBundle

    rows = [
        {"user_id": "Mailbox", "rule_id": "Exact", "marker": 1},
        {"user_id": "MAILBOX", "rule_id": "Exact", "marker": 2},
        {"user_id": "mailbox", "rule_id": "exact", "marker": 3},
        {"user_id": "Other", "rule_id": "Exact", "marker": 4},
        None,
    ]
    (tmp_path / "normalized").mkdir()
    artifact = tmp_path / "normalized" / "inbox_rule_objects.json"
    artifact.write_text(json.dumps({"records": rows}), encoding="utf-8")
    held = compare.NormalizedSections(RunBundle(tmp_path))
    scanned = 0
    get_key = compare._inbox_rule_key

    def count_key(row: dict) -> tuple[str, str]:
        nonlocal scanned
        scanned += 1
        return get_key(row)

    def markers(sections, rule: str) -> list[int]:
        finding = {"id": f"mailbox_forwarding:mailbox:{rule}:hide_from_user", "rule_id": HIDE}
        own = compare._own_inbox_rule_only(finding, sections)
        return [row["marker"] for row in own["inbox_rule_objects"]["records"]]

    monkeypatch.setattr(compare, "_inbox_rule_key", count_key)
    assert markers(held, "Exact") == markers(held, "Exact") == [1, 2]
    assert scanned == 4 and held._inbox_by_key is None
    assert markers(held, "exact") == [3]
    for rule, expected in [("Exact", [1, 2]), ("exact", [3]), ("EXACT", [])]:
        assert markers(held, rule) == expected
    assert scanned == 8
    artifact.write_text(json.dumps({"records": []}), encoding="utf-8")
    empty = compare.NormalizedSections(RunBundle(tmp_path))
    assert markers(empty, "Exact") == markers(empty, "exact") == []


@pytest.mark.parametrize(("days_ago", "listed"), [(5, "newly_assessed"), (-1, "new")])
def test_an_event_from_before_an_unread_audit_log_is_not_new(days_ago: int, listed: str) -> None:
    """What happened after the baseline is new, whatever the baseline could read."""
    from datetime import UTC, datetime, timedelta

    from auditex.compare import _unread_audit_gap

    ended = datetime(2026, 11, 11, tzinfo=UTC)
    finding = {"id": "breach:partner:x:added", "rule_id": "breach.partner_added_recent",
               "evidence": {"activity_time": (ended - timedelta(days=days_ago)).isoformat()}}
    window = {"kind": "breach_audit_window", "state": "not_assessed", "reason": "insufficient_permissions"}
    manifest = {"as_of": ended.isoformat()}
    gap = _unread_audit_gap(finding, manifest, {"breach_audit_events": {"records": [window]}})
    assert (gap == "rule_inputs:insufficient_permissions") == (listed == "newly_assessed") and (gap is None) == (listed == "new")
    assert _unread_audit_gap(finding, manifest, {"breach_audit_events": {"records": [{**window, "state": "read"}]}}) is None
