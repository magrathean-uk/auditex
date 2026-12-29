from __future__ import annotations

from typing import Any

import pytest

from azure_tenant_audit.collectors.mailbox_forwarding import MailboxForwardingCollector
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot


class _FakeClient:
    def __init__(
        self,
        users: list[dict[str, Any]],
        domains: list[dict[str, Any]],
        inbox_rules: dict[str, Any],
        mailbox_settings: dict[str, Any] | None = None,
    ) -> None:
        self._users = users
        self._domains = domains
        self._inbox_rules = inbox_rules
        self._mailbox_settings = mailbox_settings or {}
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        self.calls.append((path, dict(params or {})))
        if path == "/users":
            return list(self._users)
        if path == "/domains":
            return list(self._domains)
        raise AssertionError(f"unexpected path: {path}")

    def get_json(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> dict[str, Any]:
        self.calls.append((path, dict(params or {})))
        if path.startswith("/users/") and path.endswith("/mailFolders/inbox/messageRules"):
            user_id = path.split("/")[2]
            response = self._inbox_rules.get(user_id, [])
            if isinstance(response, Exception):
                raise response
            return {"value": response}
        if path.startswith("/users/") and path.endswith("/mailboxSettings"):
            user_id = path.split("/")[2]
            response = self._mailbox_settings.get(user_id, {})
            if isinstance(response, Exception):
                raise response
            return response
        raise AssertionError(f"unexpected path: {path}")


def test_collector_flags_external_forwarding_rule() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [
        {"id": "contoso.com", "isVerified": True, "isDefault": True},
        {"id": "contoso.onmicrosoft.com", "isVerified": True, "isDefault": False},
    ]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Forward to external",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": "attacker@evil.example", "name": "attacker"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    assert result.status == "ok"
    rules_payload = result.payload["messageRules"]["value"]
    assert len(rules_payload) == 1
    rule = rules_payload[0]
    assert rule["forwards_externally"] is True
    assert rule["external_recipients"] == ["attacker@evil.example"]


def test_mixed_case_domains_and_addresses_match_and_the_domain_list_is_not_walked_per_rule(monkeypatch) -> None:
    walks = []

    class Domains(frozenset):
        def __iter__(self):  # noqa: ANN204
            walks.append(1)
            return super().__iter__()

    fetch = MailboxForwardingCollector._fetch_accepted_domains
    monkeypatch.setattr(MailboxForwardingCollector, "_fetch_accepted_domains", lambda *args: Domains(fetch(*args)))
    recipients = ["Bob@CONTOSO.com", "eve@Contoso.Example", "Mallory@Evil.Example"]
    users = [{"id": "u1", "userPrincipalName": "Alice@Contoso.com", "mail": "Alice@Contoso.com", "accountEnabled": True}]
    domains = [{"id": "Contoso.COM", "isVerified": True}, {"id": "EVIL.example", "isVerified": False}]
    rules = {"u1": [{"id": f"rule-{n}", "displayName": "Forward", "isEnabled": True, "conditions": {},
                     "actions": {"forwardTo": [{"emailAddress": {"address": address}}]}} for n, address in enumerate(recipients)]}

    result = MailboxForwardingCollector().run({"client": _FakeClient(users, domains, rules), "top": 100})

    assert result.status == "ok"
    verdicts = [row["forwards_externally"] for row in result.payload["messageRules"]["value"]]
    assert verdicts == [False, True, True]
    assert len(walks) == 1  # the collector lists the domains once; the three rules only look theirs up


def test_collector_classifies_internal_only_forwarding() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [
        {"id": "contoso.com", "isVerified": True, "isDefault": True},
    ]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Forward internally",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": "bob@contoso.com"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["forwards_externally"] is False
    assert rule["external_recipients"] == []
    assert rule["forwards_internally"] is True


def test_collector_detects_hide_from_user_pattern() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": ".",
                "isEnabled": True,
                "actions": {
                    "moveToFolder": "RSS Feeds",
                    "delete": True,
                },
                "conditions": {
                    "subjectContains": ["invoice", "payment", "wire"],
                },
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["hide_from_user"] is True


def test_collector_records_mailbox_forwarding_settings() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    settings = {
        "u1": {
            "automaticRepliesSetting": {"status": "disabled", "internalReplyMessage": "constructed reply text"},
            "delegateMeetingMessageDeliveryOptions": "sendToDelegateAndInformationToPrincipal",
        }
    }
    collector = MailboxForwardingCollector()
    result = collector.run(
        {
            "client": _FakeClient(users, domains, inbox_rules={"u1": []}, mailbox_settings=settings),
            "top": 100,
        }
    )

    assert result.payload["mailboxSettings"]["value"] == [{
        "user_id": "u1",
        "user_principal_name": "alice@contoso.com",
        "settings": {
            # The length of a reply is kept, and never its text.
            "automaticRepliesSetting": {"status": "disabled", "hasInternalReplyMessage": True, "internalReplyMessageLength": 22},
            "delegateMeetingMessageDeliveryOptions": "sendToDelegateAndInformationToPrincipal",
        },
    }]


def test_collector_skips_users_without_mail() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": None, "accountEnabled": True},
        {"id": "u2", "userPrincipalName": "bob@contoso.com", "mail": "bob@contoso.com", "accountEnabled": True},
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {"u2": []}
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    coverage = result.coverage or []
    assert any(row["name"] == "messageRules:u2" for row in coverage)
    assert all(row["name"] != "messageRules:u1" for row in coverage)


def test_collector_records_per_user_403_in_coverage() -> None:
    from azure_tenant_audit.graph import GraphError

    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {"u1": GraphError("forbidden", status=403, request="/users/u1/mailFolders/inbox/messageRules")}

    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    assert result.status == "partial"
    coverage = result.coverage or []
    assert any(
        row["status"] == "failed" and row["error_class"] == "insufficient_permissions"
        for row in coverage
    )


# ----- A4: forwarding-action coverage + casing + display-name + shared mailbox -----


def test_collector_classifies_forward_as_attachment_to_external() -> None:
    """``forwardAsAttachmentTo`` is the sneaky cousin — historically used to attach
    sensitive mail as a forwarded attachment to bypass content filters."""
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Stash via attachment",
                "isEnabled": True,
                "actions": {
                    "forwardAsAttachmentTo": [
                        {"emailAddress": {"address": "exfil@evil.example"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["forwards_externally"] is True
    assert rule["external_recipients"] == ["exfil@evil.example"]


def test_collector_classifies_redirect_to_external() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Redirect",
                "isEnabled": True,
                "actions": {
                    "redirectTo": [
                        {"emailAddress": {"address": "out@evil.example"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["forwards_externally"] is True
    assert rule["external_recipients"] == ["out@evil.example"]


def test_collector_internal_forwarding_tolerant_of_address_casing() -> None:
    """``Alice@CONTOSO.COM`` is internal even though ``contoso.com`` is the verified domain."""
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Forward",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": "Bob@CONTOSO.COM"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["forwards_internally"] is True
    assert rule["forwards_externally"] is False
    assert rule["internal_recipients"] == ["bob@contoso.com"]


def test_collector_extracts_address_from_display_name_brackets() -> None:
    """Defensive: if Graph ever returns the ``"Alice" <alice@contoso.com>`` form, we
    must still extract the SMTP and classify correctly."""
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Forward",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": '"Carol" <carol@contoso.com>'}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["internal_recipients"] == ["carol@contoso.com"]


def test_collector_classifies_mixed_internal_and_external_recipients() -> None:
    users = [
        {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u1": [
            {
                "id": "rule-1",
                "displayName": "Forward to many",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": "bob@contoso.com"}},
                        {"emailAddress": {"address": "exfil@evil.example"}},
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["forwards_externally"] is True
    assert rule["forwards_internally"] is True
    assert rule["external_recipients"] == ["exfil@evil.example"]
    assert rule["internal_recipients"] == ["bob@contoso.com"]


def test_collector_processes_shared_mailbox_inbox_rules() -> None:
    """Shared mailboxes (``accountEnabled=False``) still expose inbox rules to a
    delegate; the collector must not skip them."""
    users = [
        {
            "id": "u-shared",
            "userPrincipalName": "support@contoso.com",
            "mail": "support@contoso.com",
            "accountEnabled": False,
            "userType": "Member",
        },
    ]
    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True}]
    rules = {
        "u-shared": [
            {
                "id": "rule-1",
                "displayName": "Cover-up",
                "isEnabled": True,
                "actions": {
                    "forwardTo": [
                        {"emailAddress": {"address": "exfil@evil.example"}}
                    ]
                },
                "conditions": {},
            }
        ]
    }
    collector = MailboxForwardingCollector()
    result = collector.run({"client": _FakeClient(users, domains, rules), "top": 100})

    rules_payload = result.payload["messageRules"]["value"]
    assert len(rules_payload) == 1
    assert rules_payload[0]["forwards_externally"] is True
    assert rules_payload[0]["user_principal_name"] == "support@contoso.com"


def test_extract_smtp_helper_normalises_inputs() -> None:
    from azure_tenant_audit.collectors.mailbox_forwarding import _extract_smtp

    assert _extract_smtp("alice@contoso.com") == "alice@contoso.com"
    assert _extract_smtp("Alice@CONTOSO.com") == "alice@contoso.com"
    assert _extract_smtp('"Alice" <alice@contoso.com>') == "alice@contoso.com"
    assert _extract_smtp("  bob@contoso.com  ") == "bob@contoso.com"
    assert _extract_smtp("mailto:carol@contoso.com") == "carol@contoso.com"
    assert _extract_smtp("not-an-email") == ""
    assert _extract_smtp(None) == ""
    assert _extract_smtp("") == ""


_HIDDEN_RSS_ID = "AAMkADhmHIDDENRSS000AAA="


class _FolderClient(_FakeClient):
    """Folder metadata reads by ``$batch``; the top-level list follows Graph and leaves out hidden folders unless asked."""

    def __init__(self, rules: dict[str, Any], *, top_level_body: Any = None) -> None:
        super().__init__(
            [{"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}],
            [{"id": "contoso.com", "isVerified": True, "isDefault": True}],
            rules,
        )
        self._top_level_body = top_level_body
        self.batches: list[list[dict[str, Any]]] = []

    def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not any(spec["path"].endswith("/mailFolders") for spec in requests):
            return [{"status": 200, "body": self.get_json(spec["path"])} for spec in requests]
        self.batches.append(requests)
        answers: list[dict[str, Any]] = []
        for spec in requests:
            if spec["path"].endswith("/mailFolders"):
                if self._top_level_body is not None:
                    answers.append({"status": 200, "body": self._top_level_body})
                    continue
                folders = [{"id": "AAMkADhmINBOX", "displayName": "Inbox"}]
                if spec["params"].get("includeHiddenFolders") == "true":
                    folders.append({"id": _HIDDEN_RSS_ID, "displayName": "RSS Feeds", "isHidden": True})
                answers.append({"status": 200, "body": {"value": folders}})
            else:
                answers.append({"status": 404, "body": {"error": {"code": "ErrorItemNotFound"}}})
        return answers


def _move_rule(folder_id: str) -> dict[str, Any]:
    return {"id": "r-move", "displayName": ".", "isEnabled": True, "conditions": {},
            "actions": {"moveToFolder": folder_id, "markAsRead": True}}


def test_a_move_to_a_hidden_rss_folder_hides_from_user() -> None:
    client = _FolderClient({"u1": [_move_rule(_HIDDEN_RSS_ID)]})
    result = MailboxForwardingCollector().run({"client": client, "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["hide_from_user"] is True
    top_level = client.batches[0][0]
    assert top_level["params"]["$select"] == "id,displayName"
    assert not any("/messages" in spec["path"] for batch in client.batches for spec in batch)


def test_a_malformed_top_level_folder_answer_leaves_the_move_rule_unknown() -> None:
    for body in ({"value": None}, {}):
        client = _FolderClient({"u1": [_move_rule(_HIDDEN_RSS_ID)]}, top_level_body=body)
        result = MailboxForwardingCollector().run({"client": client, "top": 100})

        rule = result.payload["messageRules"]["value"][0]
        assert rule["hide_from_user"] is None, body
        assert rule["hide_from_user_state"] == "unknown", body
        folders = [row for row in result.coverage if row["name"] == "mailFolders:u1"]
        assert folders and folders[0]["status"] == "failed" and folders[0]["section_scoped"] is True, body
        assert result.status == "ok", body


def test_an_empty_top_level_folder_list_still_resolves_the_move_rule() -> None:
    client = _FolderClient({"u1": [_move_rule(_HIDDEN_RSS_ID)]}, top_level_body={"value": []})
    result = MailboxForwardingCollector().run({"client": client, "top": 100})

    rule = result.payload["messageRules"]["value"][0]
    assert rule["hide_from_user"] is False
    assert rule["hide_from_user_state"] == "resolved"


_USER = {"id": "u1", "userPrincipalName": "alice@contoso.com", "mail": "alice@contoso.com", "accountEnabled": True}


def _collect(rule: dict[str, Any], *, domains: Any = ({"id": "contoso.com", "isVerified": True},)) -> tuple[Any, dict[str, Any]]:
    class Client(_FakeClient):
        def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            if path == "/domains" and isinstance(domains, Exception):
                raise domains
            return super().get_all(path, params)

    listed = [] if isinstance(domains, Exception) else list(domains)
    client = Client([_USER], listed, {"u1": [{"id": "r1", "displayName": "Rule", "isEnabled": True, **rule}]})
    result = MailboxForwardingCollector().run({"client": client})
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="r", collector_payloads={"mailbox_forwarding": result.payload}, coverage_rows=result.coverage,
    )
    return result, snapshot


def _forward(address: str | None) -> dict[str, Any]:
    return {"actions": {"forwardTo": [{"emailAddress": {"name": "Bob", "address": address}}]}}


@pytest.mark.parametrize(("rule", "domains"), [
    (_forward("bob@contoso.com"), GraphError("unavailable", status=503)),
    (_forward("/o=ExchangeLabs/ou=Exchange Administrative Group/cn=Recipients/cn=bob"), None),
    (_forward(None), None),
    ({"actions": {"forwardTo": "bob@contoso.com"}}, None),
    ({"actions": None}, None),
], ids=["domains_failed", "legacy_address", "no_address", "malformed_list", "no_actions"])
def test_a_forward_that_cannot_be_judged_is_unknown_never_external_or_clean(rule: dict[str, Any], domains: Any) -> None:
    result, snapshot = _collect(rule, **({"domains": domains} if domains else {}))

    row, = result.payload["messageRules"]["value"]
    assert row["forwards_externally"] is None and row["forwards_internally"] is None
    assert row["forwards_externally_state"] == "unknown"
    assert result.status == "partial"
    record, = snapshot["inbox_rule_objects"]["records"]
    assert "forwards_externally" not in record and record["forwards_externally_state"] == "unknown"
    assert "mailbox_forwarding.messageRules" in snapshot["snapshot"]["normalization_incomplete_sections"]
    assert "mailbox_forwarding.external_inbox_rule" not in {
        item["rule_id"] for item in build_findings([], normalized_snapshot=snapshot)}


def test_an_external_recipient_counts_beside_one_without_an_address() -> None:
    rule = _forward("eve@evil.example")
    rule["actions"]["forwardTo"].append({"emailAddress": {"name": "Bob"}})
    result, _snapshot = _collect(rule)
    row, = result.payload["messageRules"]["value"]
    assert row["forwards_externally"] is True and row["forwards_internally"] is None
    assert result.status == "ok"


@pytest.mark.parametrize(("conditions", "severity"), [
    ({}, "high"),
    ({"subjectContains": ["invoice"]}, "high"),
    ({"senderContains": ["@"]}, "high"),
    ({"senderContains": ["news.example.com"]}, "medium"),
    ({"fromAddresses": [{"emailAddress": {"address": "news@shop.example"}}]}, "medium"),
    # Hiding what a security sender writes is never ordinary filing.
    ({"fromAddresses": [{"emailAddress": {"address": "security@contoso.com"}}]}, "high"),
])
def test_a_hiding_rule_for_named_senders_only_is_graded_lower(conditions: dict[str, Any], severity: str) -> None:
    _result, snapshot = _collect({"actions": {"delete": True}, "conditions": conditions})
    found = {item["rule_id"]: item for item in build_findings([], normalized_snapshot=snapshot)}
    assert found["mailbox_forwarding.hide_from_user"]["severity"] == severity


class _SweepClient(_FakeClient):
    """``count`` mailboxes behind ``$batch``; ``posts`` holds the paths of each batch and ``listed`` the users handed out."""

    def __init__(self, count: int) -> None:
        guest = {"id": "g", "userPrincipalName": "g", "mail": "g@partner.example", "userType": "Guest"}
        users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.com", "mail": f"u{n}@contoso.com"} for n in range(count)]
        super().__init__([guest, *users], [{"id": "contoso.com", "isVerified": True}], {})
        self.posts: list[list[str]] = []
        self.listed = 0

    def iter_items(self, path: str, params: dict[str, Any] | None = None, result_limit: int | None = None) -> Any:
        for user in self.get_all(path, params):
            self.listed += 1
            yield user

    def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self.posts.append([item["path"] for item in requests])
        return [{"status": 200, "body": {"value": []} if item["path"].endswith("messageRules") else {}} for item in requests]


def test_the_sweep_reads_twenty_mailboxes_in_two_requests() -> None:
    client = _SweepClient(45)
    result = MailboxForwardingCollector().run({"client": client, "top": None})

    assert result.status == "ok"
    assert [len(post) for post in client.posts] == [20, 20, 20, 20, 5, 5]
    assert not [path for path, _ in client.calls if path.startswith("/users/")], "no mailbox is read alone"
    assert client.calls[0][1]["$top"] == "500"
    names = [row["name"] for row in result.coverage]
    assert names[2:6] == ["messageRules:u0", "mailboxSettings:u0", "messageRules:u1", "mailboxSettings:u1"]
    assert len(names) == 2 + 90


def test_top_limits_the_sweep_and_is_recorded_as_a_cut() -> None:
    from azure_tenant_audit.collection_gaps import sample_only

    client = _SweepClient(45)
    result = MailboxForwardingCollector().run({"client": client, "top": 5})

    assert [len(post) for post in client.posts] == [5, 5] and client.listed == 7
    users = result.coverage[0]
    assert (users["status"], users["truncation_reason"], users["error_class"]) == ("partial", "operator_limit", "collection_limit")
    assert result.status == "partial"
    for section in ("messageRules", "mailboxSettings"):
        assert result.payload[section]["collection_truncated"] is True
        assert result.payload[section]["truncation_reason"] == "operator_limit"

    assert MailboxForwardingCollector().run({"client": _SweepClient(5), "top": 5}).status == "ok"
    with sample_only():
        sampled = MailboxForwardingCollector().run({"client": _SweepClient(45), "top": 5})
    assert sampled.status == "ok" and sampled.coverage[0]["bounded_sample"] is True


def test_a_mailbox_that_is_refused_or_missing_leaves_the_others_of_its_batch_alone() -> None:
    class Mixed(_SweepClient):
        def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
            special = {
                "/users/u0/mailFolders/inbox/messageRules": (404, "MailboxNotEnabledForRESTAPI"),
                "/users/u1/mailFolders/inbox/messageRules": (403, "ErrorAccessDenied"),
            }
            answers = super().get_batch(requests)
            for item, answer in zip(requests, answers, strict=True):
                if item["path"] in special:
                    status, code = special[item["path"]]
                    answer.update(status=status, body={"error": {"code": code, "message": "refused"}})
            return answers

    client = Mixed(3)
    result = MailboxForwardingCollector().run({"client": client, "top": None})
    rows = {row["name"]: row for row in result.coverage}
    assert rows["messageRules:u0"]["reason"] == rows["mailboxSettings:u0"]["reason"] == "no_mailbox"
    assert rows["messageRules:u1"]["error_class"] == "insufficient_permissions"
    assert rows["mailboxSettings:u1"]["status"] == rows["messageRules:u2"]["status"] == "ok"
    assert client.posts[1] == ["/users/u1/mailboxSettings", "/users/u2/mailboxSettings"]


def test_an_access_check_looks_at_one_page_of_users_however_few_have_a_mailbox() -> None:
    """The limit counts mailboxes. In a tenant with few of them it paged through every user, five at a time."""
    from azure_tenant_audit.collection_gaps import sample_only

    class NoMail(_SweepClient):
        def __init__(self, count: int) -> None:
            super().__init__(count)
            for user in self._users:
                user["mail"] = None

    client = NoMail(3000)
    with sample_only():
        result = MailboxForwardingCollector().run({"client": client, "top": 5, "page_size": 5})
    # One row past the page shows that there are more users, and it is not kept.
    assert client.listed == 501 and client.calls[0][1]["$top"] == "500"
    assert result.status == "ok" and result.coverage[0]["bounded_sample"] is True and result.coverage[0]["item_count"] == 500

    # A run reads them all: only that shows that nobody else has a mailbox.
    client = NoMail(3000)
    assert MailboxForwardingCollector().run({"client": client, "top": 5}).status == "ok" and client.listed == 3001
