"""An inbox rule that moves mail names its folder by an ID. Reading the folder needs a permission that is optional; without
it one such rule left every mailbox check of the tenant open, those that do not need the folder included."""
from __future__ import annotations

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
    objects: dict[str, Any] | None = None,
) -> tuple[int, Path, dict[str, Any]]:
    users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member"} for n in range(2)]
    lists = {"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}],
             "/users/u0/mailFolders/inbox/messageRules": list(rules), "/users/u1/mailFolders/inbox/messageRules": []}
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
