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
            "automaticRepliesSetting": {"status": "disabled"},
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

    forwarding = result.payload["mailboxSettings"]["value"]
    assert forwarding[0]["user_id"] == "u1"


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
        assert folders and folders[0]["status"] == "failed", body
        assert result.status == "partial", body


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


class _RefusedSweep(_SweepClient):
    """Refuses each read of the mailboxes in ``refused``; the others answer."""

    def __init__(self, count: int, refused: range, status: int = 403, kinds: tuple[str, ...] = ("messageRules", "mailboxSettings")) -> None:
        super().__init__(count)
        self.refused, self.status, self.kinds = {f"u{n}" for n in refused}, status, kinds

    def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        answers = super().get_batch(requests)
        for item, answer in zip(requests, answers, strict=True):
            if item["path"].split("/")[2] in self.refused and item["path"].endswith(self.kinds):
                answer.update(status=self.status, body={"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})
        return answers


def test_a_grant_that_is_missing_for_every_mailbox_is_one_gap_per_read() -> None:
    client = _RefusedSweep(45, range(45))
    result = MailboxForwardingCollector().run({"client": client, "top": None})

    rows = {row["name"]: row for row in result.coverage[2:]}
    assert list(rows) == ["messageRules", "mailboxSettings"] and result.status == "partial"
    for row in rows.values():
        assert (row["status"], row["error_class"], row["unread_mailbox_count"]) == ("failed", "insufficient_permissions", 45)
        assert "45 mailboxes" in row["error"]
    assert result.payload["messageRules"] == {"value": [], "status": "partial"}
    # An app can be limited to some mailboxes, so the first refusals say nothing about the later ones: each was asked.
    assert sum(len(post) for post in client.posts) == 90


def test_only_the_read_that_was_refused_everywhere_is_one_gap() -> None:
    result = MailboxForwardingCollector().run({"client": _RefusedSweep(12, range(12), kinds=("messageRules",)), "top": None})
    names = [row["name"] for row in result.coverage[2:]]
    assert names.count("messageRules") == 1 and names.count("mailboxSettings") == 0
    assert len([name for name in names if name.startswith("mailboxSettings:")]) == 12


@pytest.mark.parametrize("client", [
    pytest.param(_RefusedSweep(45, range(44)), id="the last mailbox was read"),
    pytest.param(_RefusedSweep(9, range(9)), id="a handful of mailboxes"),
    pytest.param(_RefusedSweep(45, range(45), status=500), id="a service fault"),
])
def test_other_failures_name_each_mailbox(client: _RefusedSweep) -> None:
    result = MailboxForwardingCollector().run({"client": client, "top": None})
    failed = [row["name"] for row in result.coverage if row["status"] == "failed"]
    assert len(failed) == 2 * len(client.refused) and all(":" in name for name in failed)


def test_a_missing_grant_raises_two_findings_not_two_per_mailbox(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from graph_fakes import FakeGraph, load, run_collectors

    users = [{"id": f"u{n}", "userPrincipalName": f"u{n}@contoso.example", "mail": f"u{n}@contoso.example", "userType": "Member"} for n in range(30)]
    refused = {f"/users/u{n}/{path}": (403, "Access is denied.") for n in range(30) for path in ("mailFolders/inbox/messageRules", "mailboxSettings")}
    fake = FakeGraph(lists={"/users": users, "/domains": [{"id": "contoso.example", "isVerified": True}]}, errors=refused)
    code, run_dir = run_collectors(monkeypatch, tmp_path, fake, "mailbox_forwarding")
    issues = [row for row in load(run_dir, "findings/findings.json") if row["rule_id"].startswith("collector.issue.")]
    assert code == 1 and len(issues) == 2
    assert load(run_dir, "run-manifest.json")["overall_status"] == "partial"
