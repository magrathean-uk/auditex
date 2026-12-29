"""A read that is made once for every mailbox and refused for all of them is one fault: the grant is missing. It raised a
blocker and a high finding for each mailbox, thousands in a large tenant."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph, load, run_collectors

REFUSED = (403, "Access is denied.")
KINDS = {"messageRules": "mailFolders/inbox/messageRules", "mailboxSettings": "mailboxSettings"}


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int, errors: dict[str, Any],
) -> tuple[Path, list[dict[str, Any]], list[dict[str, Any]]]:
    """The run folder, its collector findings about single reads, and its blockers."""
    users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member"}
             for n in range(count)]
    fake = FakeGraph(
        lists={"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}],
               **{f"/users/u{n}/{KINDS['messageRules']}": [] for n in range(count)}},
        objects={f"/users/u{n}/mailboxSettings": {"timeZone": "UTC"} for n in range(count)}, errors=errors)
    _, run_dir = run_collectors(monkeypatch, tmp_path, fake, "mailbox_forwarding")
    issues = [row for row in load(run_dir, "findings/findings.json") or []
              if row["rule_id"].startswith("collector.issue.") and row["id"].count(":") == 2]
    return run_dir, issues, load(run_dir, "blockers/blockers.json") or []


def _refuse(numbers: range, answer: tuple[int, str] = REFUSED, kinds: tuple[str, ...] = tuple(KINDS)) -> dict[str, Any]:
    return {f"/users/u{n}/{KINDS[kind]}": answer for n in numbers for kind in kinds}


def test_a_missing_grant_is_one_finding_for_each_kind_of_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir, issues, blockers = _run(tmp_path, monkeypatch, 30, _refuse(range(30)))
    assert [row["id"] for row in issues] == ["mailbox_forwarding:messageRules:*", "mailbox_forwarding:mailboxSettings:*"]
    for issue in issues:
        assert issue["severity"] == "high" and "30 objects" in issue["error"] and "aggregated_count" not in issue
        _, kind, _ = issue["id"].split(":")
        item = f"{kind}:*"
        endpoint = f"/users/{{id}}/{KINDS[kind]}"
        [(position, cited)] = [(i, blocker) for i, blocker in enumerate(blockers) if blocker["item"] == item]
        assert (cited["endpoint"], cited["error_class"], cited["refused_read_count"]) == (endpoint, "insufficient_permissions", 30)
        (ref,) = issue["evidence_refs"]
        expected_ref = {
            "artifact_path": "blockers/blockers.json", "artifact_kind": "blockers_json", "collector": "mailbox_forwarding",
            "record_key": f"mailbox_forwarding:{item}", "source_name": item, "json_pointer": f"/{position}",
            "endpoint": endpoint, "response_status": "failed", "resolved": True,
        }
        assert {key: ref.get(key) for key in expected_ref} == expected_ref
    # What was read, and what was not, stays on record for each mailbox, so a later resume can replace it.
    names = [row["name"] for row in load(run_dir, "coverage.json")]
    assert {f"{kind}:u{n}" for kind in KINDS for n in range(30)} <= set(names)


def test_only_the_kind_that_was_refused_everywhere_is_one_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, issues, _ = _run(tmp_path, monkeypatch, 12, _refuse(range(12), kinds=("messageRules",)))
    assert [row["id"] for row in issues] == ["mailbox_forwarding:messageRules:*"]


@pytest.mark.parametrize(("count", "refused"), [
    pytest.param(30, 29, id="one mailbox was read"), pytest.param(9, 9, id="a handful of mailboxes"),
])
def test_otherwise_it_matters_which_mailbox_was_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int, refused: int) -> None:
    _, issues, _ = _run(tmp_path, monkeypatch, count, _refuse(range(refused)))
    assert {row["id"] for row in issues} == {f"mailbox_forwarding:{kind}:u{n}" for kind in KINDS for n in range(refused)}


def test_a_service_fault_is_no_missing_grant(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, issues, _ = _run(tmp_path, monkeypatch, 12, _refuse(range(12), (500, "Service unavailable")))
    assert len(issues) == 24


def test_another_failure_beside_the_refusals_keeps_its_own_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    errors = {**_refuse(range(29)), **_refuse(range(29, 30), (500, "Service unavailable"))}
    _, issues, _ = _run(tmp_path, monkeypatch, 30, errors)
    assert {row["id"] for row in issues} == {f"mailbox_forwarding:{kind}:{which}" for kind in KINDS for which in ("*", "u29")}


def test_a_user_without_a_mailbox_has_nothing_to_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    answered = FakeGraph.get_batch

    def get_batch(self: FakeGraph, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        answers = answered(self, requests)
        for answer in answers:
            if answer["status"] == 404:
                answer["body"]["error"]["code"] = "MailboxNotEnabledForRESTAPI"
        return answers

    monkeypatch.setattr(FakeGraph, "get_batch", get_batch)
    errors = {**_refuse(range(25)), **_refuse(range(25, 30), (404, "The mailbox is not enabled."))}
    run_dir, issues, _ = _run(tmp_path, monkeypatch, 30, errors)
    skipped = [row for row in load(run_dir, "coverage.json") if row.get("reason") == "no_mailbox"]
    assert len(skipped) == 10
    assert [row["id"] for row in issues] == ["mailbox_forwarding:messageRules:*", "mailbox_forwarding:mailboxSettings:*"]
