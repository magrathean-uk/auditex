"""Breach signals for Exchange and Gmail rules that suppress security mail."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from test_google_breach_events import _findings
from test_mailbox_forwarding_collector import _FakeClient

from auditex.google_workspace.breach_rules import gmail_security_sender_coverage
from auditex.google_workspace.security_senders import minimise_gmail_filter_senders
from azure_tenant_audit.breach import mail
from azure_tenant_audit.collectors.mailbox_forwarding import (
    MailboxForwardingCollector,
    _classify_message_rule,
)
from azure_tenant_audit.data_minimisation import prepare_graph_inbox_rule_replay
from azure_tenant_audit.normalize import build_normalized_snapshot

M365_SENDER = "account-security-noreply@accountprotection.microsoft.com"
GMAIL_SENDER = "no-reply@accounts.google.com"
NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)


@pytest.mark.parametrize(("actions", "conditions", "resolved", "enabled", "expected"), [
    ({"delete": True}, {"fromAddresses": [{"emailAddress": {"address": M365_SENDER}}]}, set(), True, True),
    ({"permanentDelete": True}, {"senderContains": ["IT@ACME.EXAMPLE"]}, set(), True, True),
    ({"moveToFolder": "folder42"}, {"senderContains": ["security@acme.example"]}, {"folder42"}, True, True),
    ({"moveToFolder": "deleteditems"}, {"senderContains": ["security@acme.example"]}, None, True, True),
    ({"markAsRead": True, "moveToFolder": "folder422"}, {"senderContains": [M365_SENDER]}, None, True, True),
    ({"delete": True}, {"senderContains": ["news@acme.example"]}, set(), True, False),
    ({"markAsRead": True}, {"senderContains": [M365_SENDER]}, set(), True, False),
    ({"moveToFolder": "folder42"}, {"senderContains": [M365_SENDER]}, set(), True, False),
    ({"delete": True}, {"senderContains": [M365_SENDER]}, set(), False, True),
    ({"delete": True}, {"senderContains": [M365_SENDER]}, set(), "false", True),
    ({"delete": True}, {"senderContains": None}, set(), True, None),
    ({"delete": None}, {"senderContains": [M365_SENDER]}, set(), True, None),
    ({"delete": True}, {"senderContains": []}, set(), True, False),
    ({"delete": True}, {"fromAddresses": [{}]}, set(), True, None),
    ({"delete": True}, {"senderContains": [None]}, set(), True, None),
    ({"delete": True}, None, set(), True, None),
    ({"moveToFolder": "folder42"}, {"senderContains": [M365_SENDER]}, None, True, None),
])
def test_exchange_classifies_the_raw_rule_without_retaining_sender_addresses(actions, conditions, resolved, enabled, expected):
    raw = {"id": "r1", "displayName": "Alerts", "isEnabled": enabled, "actions": actions, "conditions": conditions}
    collected = _classify_message_rule(raw, {"id": "u1", "mail": "u@acme.example"},
                                       {"acme.example"}, deleted_folder_ids=resolved)
    assert collected["suppresses_security_sender"] is expected
    assert M365_SENDER not in json.dumps(collected)
    assert "security@acme.example" not in json.dumps(collected)
    if isinstance(conditions, dict) and conditions.get("senderContains") == [M365_SENDER]:
        assert collected["conditions"]["senderContainsCount"] == 1
    snap = build_normalized_snapshot(
        tenant_name="Acme", run_id="r", collector_payloads={"mailbox_forwarding": {"messageRules": {"value": [collected]}}},
    )
    findings = mail.security_sender_rules(snap, now=NOW, window_days=30)
    assert [row["id"] for row in findings] == (
        ["breach:u1:r1:deletes_security_sender"] if expected is True and enabled is True else []
    )
    gap, _ = mail.security_sender_coverage(snap, now=NOW, window_days=30)
    assert gap == ({"breach.inbox_rule_deletes_security_sender": "inbox_rule_security_sender_unreadable"}
                   if type(enabled) is not bool or (enabled and expected is None) else {})


def test_legacy_exchange_replay_evaluates_conjunctive_conditions_and_sender_exceptions():
    base = {
        "rule_id": "r1", "user_id": "u1", "display_name": "Security",
        "is_enabled": True, "actions": {"delete": True}, "conditions": {
            "fromAddresses": [{"emailAddress": {"address": "Security@Acme.example"}}],
            "senderContains": ["acme.example"],
        },
    }
    sample = {
        "domains_hybrid": {"domains": {"value": [{"id": "Acme.example", "isVerified": True}]}},
        "mailbox_forwarding": {"messageRules": {"value": [
            base,
            {**base, "rule_id": "r2", "exceptions": {"senderContains": ["security@acme.example"]}},
            {**base, "rule_id": "r3", "conditions": {**base["conditions"], "senderContains": ["other.example"]}},
            {**base, "rule_id": "r4", "conditions": {"senderContainsCount": 1, "hasSenderContains": True}},
        ]}},
    }
    replay = prepare_graph_inbox_rule_replay(sample)
    rules = replay["mailbox_forwarding"]["messageRules"]["value"]
    assert [row["suppresses_security_sender"] for row in rules] == [True, False, False, None]
    assert "Security@Acme.example" not in json.dumps(replay)
    assert prepare_graph_inbox_rule_replay(replay) == replay


@pytest.mark.parametrize("outcome", ["complete", "malformed", "wrong_endpoint"])
def test_exchange_rule_pagination_supplies_a_complete_mailbox_or_a_gap(outcome):
    cursor = "https://graph.microsoft.com/v1.0/users/u1/mailFolders/inbox/messageRules?$skip=1"
    hit = {"id": "r1", "isEnabled": True, "actions": {"delete": True}, "conditions": {"senderContains": [M365_SENDER]}}
    continuation = "https://graph.microsoft.com/v1.0/users/u1/messages" if outcome == "wrong_endpoint" else cursor
    traversed = []

    class Client(_FakeClient):
        def get_json(self, path, **kwargs):
            if kwargs.get("full_url"):
                traversed.append(path)
                return {"value": [hit]} if outcome == "complete" else {}
            result = super().get_json(path, **kwargs)
            if path.endswith("/messageRules"):
                result["@odata.nextLink"] = continuation
            return result

    client = Client([{"id": "u1", "mail": "u@acme.example"}], [{"id": "acme.example", "isVerified": True}], {})
    result = MailboxForwardingCollector().run({"client": client})
    assert traversed == ([] if outcome == "wrong_endpoint" else [cursor])
    status = next(row["status"] for row in result.coverage if row["name"] == "messageRules:u1")
    assert status == ("ok" if outcome == "complete" else "failed")
    assert [row["suppresses_security_sender"] for row in result.payload["messageRules"]["value"]] == (
        [True] if outcome == "complete" else []
    )
    snap = build_normalized_snapshot(
        tenant_name="Acme", run_id="r", collector_payloads={"mailbox_forwarding": result.payload},
    )
    gap, _ = mail.security_sender_coverage(snap, now=NOW, window_days=30)
    assert gap == ({} if outcome == "complete" else {
        "breach.inbox_rule_deletes_security_sender": "inbox_rule_security_sender_unreadable",
    })


@pytest.mark.parametrize(("criteria", "expected"), [
    ({"from": "linkedin.com"}, False),
    ({"from": "@linkedin.com"}, False),
    ({"from": "google.com"}, True),
    ({"from": "@ACCOUNTS.GOOGLE.COM"}, True),
    ({"from": "no-reply"}, True),
    ({"query": "from:accounts.google.com"}, True),
    ({"query": "from:me"}, False),
    ({"query": "from:linkedin.com OR from:google.com"}, True),
    ({"query": "from:google.com from:no-reply"}, True),
    ({"from": "google.com", "query": "from:no-reply"}, True),
    ({"query": "from:google.com -from:@accounts.google.com"}, False),
    ({"query": "from:(accounts.google.com OR linkedin.com)"}, True),
    ({"query": "from: from:google.com"}, None),
    ({"query": "--from:google.com"}, None),
])
def test_gmail_classifies_partial_sender_constraints_in_memory(criteria, expected):
    mailbox = {"filters": [{"id": "f1", "criteria": criteria, "action": {"addLabelIds": ["TRASH"]}}]}
    [row] = minimise_gmail_filter_senders(mailbox, {"acme.example"}, True, query_read=True)["filters"]
    assert row["from_security_sender"] is expected
    assert row["criteria"] == {}


@pytest.mark.parametrize(("criteria", "expected"), [
    ({"from": "security@acme.example OR alerts"}, True),
    ({"from": "news@acme.example|security@acme.example"}, True),
    ({"from": "{news@acme.example security@acme.example}"}, True),
    ({"from": "(news@acme.example OR security@acme.example)"}, True),
    ({"query": "from:(security@acme.example)"}, True),
    ({"query": "from:(security@acme.example) AND -from:news@acme.example"}, True),
    ({"query": "from:(security@acme.example) -from:security@acme.example"}, False),
    ({"query": "subject:news OR subject:billing"}, False),
    ({"query": "subject:(newsletter OR digest)"}, False),
    ({"query": "to:(hr OR payroll)"}, False),
    ({"query": "subject:{noreply billing}"}, False),
    ({"query": "from:security@acme.example OR alerts"}, True),
    ({"query": "from:{news@acme.example security@acme.example}"}, True),
    ({"from": "news@acme.example OR billing@acme.example"}, False),
    ({"from": "security@acme.example OR helpdesk@acme.example", "query": "-from:security@acme.example"}, True),
    ({"from": "security@acme.example OR billing@acme.example", "query": "-from:security@acme.example"}, False),
    ({"from": "Security Team <security@acme.example>"}, True),
    ({"from": '"Security AND Alerts" <security@acme.example>'}, True),
    ({"from": "SECURITY@ACME.EXAMPLE"}, True),
    ({"from": "{security@acme.example alerts"}, None),
    ({"from": "security@acme.example OR"}, None),
    ({"from": "security@acme.example AND alerts"}, None),
    ({"from": "-security@acme.example"}, None),
    ({"from": "security@acme.example OR subject:weekly"}, None),
    ({"query": "from:(security@acme.example"}, None),
    ({"query": "from:security@acme.example OR subject:weekly"}, None),
    ({"query": "from:security@acme.example unknown:weekly"}, None),
    ({"query": "from:security@acme.example AND"}, None),
    ({"query": "subject:(alert from:security@acme.example)"}, None),
    ({"query": "subject:{alert from:security@acme.example}"}, None),
    ({"query": "to:(me from:security@acme.example)"}, None),
    ({"from": None}, None),
    ({"query": []}, None),
])
def test_gmail_classifies_sender_alternatives_and_leaves_ambiguous_syntax_unreadable(criteria, expected):
    mailbox = {"user_email": "u@acme.example", "filters": [
        {"id": "f1", "criteria": criteria, "action": {"addLabelIds": ["TRASH"]}},
    ]}
    minimised = minimise_gmail_filter_senders(mailbox, {"acme.example"}, True, query_read=True)
    [row] = minimised["filters"]
    assert row["from_security_sender"] is expected
    assert "query" not in row["criteria"]
    if isinstance(sender := criteria.get("from"), str) and " OR " in sender:
        assert "from" not in row["criteria"]
    if expected is None:
        snapshot = {"google_mailbox_settings": {"records": [minimised]}}
        assert gmail_security_sender_coverage(snapshot, now=NOW, window_days=30) == (
            {"google.breach_filter_trashes_security_sender": "gmail_security_filter_unreadable"}, {},
        )


def test_gmail_offline_filter_detection_minimises_query_and_handles_actions(tmp_path):
    rows = [
        {"id": "trash", "criteria": {"query": 'from:"SECURITY@acme.example" "my unique private phrase"'},
         "action": {"addLabelIds": ["TRASH"]}},
        {"id": "archive", "criteria": {"from": GMAIL_SENDER}, "action": {"removeLabelIds": ["INBOX"]}},
        {"id": "mark-and-skip", "criteria": {"query": "{from:security@alias.example from:news@other.example}"},
         "action": {"removeLabelIds": ["UNREAD", "INBOX"]}},
        {"id": "read", "criteria": {"from": GMAIL_SENDER}, "action": {"removeLabelIds": ["UNREAD"]}},
        {"id": "forward", "criteria": {"query": f"from:{GMAIL_SENDER}"}, "action": {"forward": "it@acme.example"}},
        {"id": "newsletter", "criteria": {"query": "from:newsletter@acme.example"}, "action": {"addLabelIds": ["TRASH"]}},
        {"id": "excluded", "criteria": {"from": GMAIL_SENDER, "query": f"-from:{GMAIL_SENDER}"},
         "action": {"addLabelIds": ["TRASH"]}},
    ]
    sample = {
        "google_directory": {"domains": {"value": [
            {"domainName": "acme.example", "domainAliases": [{"domainAliasName": "alias.example"}]},
        ]}},
        "google_gmail_settings": {"mailboxSettings": {"value": [{"userEmail": "u@acme.example", "filters": rows}]}},
    }
    run, findings = _findings(tmp_path, sample)
    assert sorted(row["returned_value"]["filter_id"] for row in findings) == ["archive", "mark-and-skip", "trash"]
    assert {row["rule_id"] for row in findings} == {"google.breach_filter_trashes_security_sender"}
    for path in (run / "raw/google_gmail_settings.json", run / "normalized/google_mailbox_settings.json"):
        evidence = path.read_text()
        assert "my unique private phrase" not in evidence
        assert '"query"' not in evidence and "SECURITY@acme.example" not in evidence
        assert '"from_security_sender": true' in evidence


@pytest.mark.parametrize(("mailbox", "reason"), [
    ({"user_email": "me", "filters": []}, "subject_scoped"),
    ({"user_email": "u@acme.example", "delegates_error": {"error_class": "subject_scope"}}, "subject_scoped"),
    ({"user_email": "u@acme.example", "filters_error": {"error_class": "forbidden"}}, "gmail_security_filter_unreadable"),
    ({"user_email": "u@acme.example", "filters": [{"id": "a", "action": {"addLabelIds": None}}]}, "gmail_security_filter_unreadable"),
    ({"user_email": "u@acme.example", "filters": [{"id": "a", "action": {"addLabelIds": ["TRASH"]}}]},
     "gmail_security_filter_unreadable"),
])
def test_gmail_partial_or_subject_scoped_evidence_has_a_gap(mailbox, reason):
    snapshot = {"google_mailbox_settings": {"records": [mailbox]}}
    assert gmail_security_sender_coverage(snapshot, now=NOW, window_days=30) == (
        {"google.breach_filter_trashes_security_sender": reason}, {},
    )
