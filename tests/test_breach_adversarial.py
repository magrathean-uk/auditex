"""Offline mutation coverage, literal oracle checks and report classification."""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import json
import random
import sys
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
adversarial = importlib.import_module("breach-adversarial")

from synth_tenants.mutate import (  # noqa: E402
    Attempt,
    MutationError,
    apply_data,
    data_mutation,
    mutate_corpus,
    still_benign,
    still_malicious,
)

SMALL = SCRIPTS / "synth_tenants" / "specs" / "breach-small.json"
NOW = datetime(2026, 11, 11, 12, tzinfo=UTC)
DOC = "https://learn.microsoft.com/en-us/graph/api/resources/messagerule?view=graph-rest-1.0"


@pytest.fixture(scope="module")
def small_corpora(tmp_path_factory):
    return adversarial.PROOF.generate_corpora(SMALL, tmp_path_factory.mktemp("base"))


def _forwarding_plants(labels):
    return [plant for plant in labels["plants"]
            if plant["signal"] == "m365.mail_forwarding_rule" and plant["kind"] == "forward_and_hide"]


@pytest.fixture(scope="module")
def forwarding_tenant(small_corpora):
    tenant, = [path.parent for path in small_corpora[0].glob("*/labels.json")
               if _forwarding_plants(json.loads(path.read_text()))]
    return tenant


@pytest.fixture
def forwarding_base(forwarding_tenant):
    return f"{forwarding_tenant.parent.name}/{forwarding_tenant.name}"


def _files(corpus):
    return sorted(path.relative_to(corpus) for path in corpus.rglob("*") if path.is_file())


def test_seed_reproduces_every_mutated_byte_and_manifest(small_corpora, tmp_path):
    ops = adversarial._operators(None)
    for corpus in small_corpora:
        first = tmp_path / "first" / corpus.name
        second = tmp_path / "second" / corpus.name
        a = mutate_corpus(corpus, first, 7001, ops, 3)
        b = mutate_corpus(corpus, second, 7001, reversed(ops), 3)
        assert a == b
        assert a
        assert all(sum(attempt.base == name for attempt in a) <= 3 for name in {attempt.base for attempt in a})
        paths = _files(first)
        assert paths == _files(second)
        assert Path("SHA256SUMS") in paths
        for path in paths:
            assert (first / path).read_bytes() == (second / path).read_bytes()
        manifest = (first / "SHA256SUMS").read_text(encoding="ascii").splitlines()
        assert manifest == [
            f"{hashlib.sha256((first / path).read_bytes()).hexdigest()}  {path.as_posix()}"
            for path in paths if path != Path("SHA256SUMS")
        ]
        changed = next(attempt for attempt in a if not attempt.label_broken)
        result = first / changed.tenant
        base = corpus / changed.base
        meta = json.loads((result / "meta.json").read_text())
        assert (meta["base"], meta["mutation"]) == (changed.base, changed.operator)
        assert (result / "labels.json").read_bytes() == (base / "labels.json").read_bytes()
        assert (result / "sample.json").read_bytes() != (base / "sample.json").read_bytes()


def test_small_spec_covers_the_operator_registry_and_assessed_catalogue(small_corpora, tmp_path):
    ops = adversarial._operators(None)
    attempts = [attempt for corpus in small_corpora
                for attempt in mutate_corpus(corpus, tmp_path / corpus.name, 7001, ops, len(ops))]
    assert {attempt.operator for attempt in attempts if not attempt.label_broken} == {op.id for op in ops}
    signals = {
        "m365.app_credential",
        "m365.consent_grant",
        "m365.mail_forwarding_rule",
        "m365.domain_federation",
        "m365.ca_exclusion",
        "m365.partner_relationship",
        "m365.cross_tenant_sync",
        "m365.federation_configuration",
        "m365.inbox_rule_deletes_security_sender",
        "gws.dwd_client",
        "gws.oauth_scope",
        "gws.gmail_forwarding_filter",
        "gws.super_admin",
        "gws.token_authorize_spread",
        "gws.filter_trashes_security_sender",
    }
    assert {signal for attempt in attempts for signal in attempt.signals if attempt.kind == "evasion"} == signals
    assert set(adversarial.PROOF.catalogue_rules()) == signals
    assert any(attempt.kind == "benign" and not attempt.signals for attempt in attempts)


def _activity(name, target, **details):
    return {"security": {"breachAudits": {"value": [
        {"id": "audit-1", "activityDateTime": "2026-11-03T16:45:00Z", "activityDisplayName": name,
         "result": "success", "targetResources": [{"id": target, **details}]},
    ]}}}


def _gws_audit(name, params):
    return {"google_breach_events": {"breachEvents": {"value": [
        {"id": {"time": "2026-11-03T16:45:00Z", "uniqueQualifier": "g-audit-1"},
         "events": [{"name": name, "parameters": params}]},
    ]}}}


def _rule(actions, conditions=None):
    return {"mailbox_forwarding": {"messageRules": {"value": [
        {"rule_id": "rule-1", "user_id": "marie", "is_enabled": True,
         "display_name": "Team rules", "actions": actions, "conditions": conditions or {}},
    ]}}}


def _mailbox(filter_):
    return {
        "google_directory": {"domains": {"value": [{"domainName": "corp.example", "verified": True}]}},
        "google_gmail_settings": {"mailboxSettings": {"value": [
            {"userEmail": "user@corp.example", "filters": [filter_]},
        ]}},
    }


ORACLE_CASES = [
    ("m365.app_credential", "sp_credential", ["sp-1", "key-1"],
     {"app_credentials": {"servicePrincipalCredentials": {"value": [
         {"id": "sp-1", "password_credentials": [{"key_id": "key-1", "start_date_time": "2026-11-02T01:00:00Z",
                                                 "end_date_time": "2027-11-02T01:00:00Z"}]},
     ]}}}, "/app_credentials/servicePrincipalCredentials/value/0/password_credentials/0/start_date_time", "2025-11-02T01:00:00Z"),
    ("m365.consent_grant", "unverified_high_scope", ["sp-1", "grant-1"],
     {"app_consent": {"servicePrincipals": {"value": [{"id": "sp-1", "appOwnerOrganizationId": "foreign", "verifiedPublisher": {}}]},
                      "oauth2PermissionGrants": {"value": [{"id": "grant-1", "clientId": "sp-1", "scope": "User.Read Mail.Send"}]}}},
     "/app_consent/servicePrincipals/value/0/verifiedPublisher", {"verifiedPublisherId": "verified"}),
    ("m365.app_credential", "older_certificate", ["app-1", "key-1"],
     _activity("Update application \u2013 Certificates and secrets management ", "app-1", modifiedProperties=[
         {"displayName": "KeyDescription", "oldValue": "[]", "newValue": '["[KeyIdentifier=key-1,KeyType=AsymmetricX509Cert,KeyUsage=Verify,DisplayName=x]"]'},
     ]), "/security/breachAudits/value/0/targetResources/0/modifiedProperties/0/newValue", "[]"),
    ("m365.app_credential", "ordinary_app", ["app-1", "key-1"],
     {"app_credentials": {"applicationCredentials": {"value": [
         {"id": "app-1", "password_credentials": [{"key_id": "key-1", "start_date_time": "2026-11-02T01:00:00Z",
                                                  "end_date_time": "2027-11-02T01:00:00Z"}]},
     ]}}}, "/app_credentials/applicationCredentials/value/0/password_credentials/0/start_date_time", "2025-11-02T01:00:00Z"),
    ("m365.consent_grant", "application_permission", ["sp-1", "role-1"],
     {"app_consent": {"servicePrincipals": {"value": [{"id": "sp-1", "appOwnerOrganizationId": "foreign", "verifiedPublisher": {}}]},
                      "servicePrincipalAppRoleAssignments": {"value": [{"servicePrincipalId": "graph", "assignments": [
                          {"id": "role-1", "principalId": "sp-1", "appRoleId": "810c84a8-4a9e-49e6-bf7d-12d183f40d01"}]}]}}},
     "/app_consent/servicePrincipals/value/0/verifiedPublisher", {"verifiedPublisherId": "verified"}),
    ("m365.ca_exclusion", "guests_excluded", ["policy-1"],
     {"conditional_access": {"conditionalAccessPolicies": {"value": [
         {"id": "policy-1", "state": "enabled", "modifiedDateTime": "2026-10-15T01:00:00Z",
          "conditions": {"users": {"excludeUsers": [], "excludeGuestsOrExternalUsers": {"guestOrExternalUserTypes": "b2bCollaborationGuest"}}}},
     ]}}}, "/conditional_access/conditionalAccessPolicies/value/0/modifiedDateTime", "2026-01-15T01:00:00Z"),
    ("m365.mail_forwarding_rule", "forward_and_hide", ["rule-1", "marie"],
     _rule({"redirectTo": [{"emailAddress": {"address": "out@relay.example"}}], "permanentDelete": True}),
     "/mailbox_forwarding/messageRules/value/0/actions/permanentDelete", False),
    ("m365.mail_forwarding_rule", "obscure_name", ["rule-1"],
     {"mailbox_forwarding": {"messageRules": {"value": [
         {"rule_id": "rule-1", "user_id": "u-1", "is_enabled": True, "display_name": " ．． ", "actions": {"delete": True}},
     ]}}}, "/mailbox_forwarding/messageRules/value/0/display_name", "Work"),
    ("m365.domain_federation", "domain_added", ["new.example", "audit-1"],
     _activity("Add unverified domain", "new.example"), "/security/breachAudits/value/0/result", "failure"),
    ("m365.ca_exclusion", "user_excluded", ["policy-1"],
     {"conditional_access": {"conditionalAccessPolicies": {"value": [
         {"id": "policy-1", "state": "enabled", "modifiedDateTime": "2026-10-15T01:00:00Z",
          "grantControls": {"builtInControls": ["mfa"]}, "conditions": {"users": {"excludeUsers": ["u1"]}}},
     ]}}}, "/conditional_access/conditionalAccessPolicies/value/0/state", "enabledForReportingButNotEnforced"),
    ("m365.partner_relationship", "partner_added", ["partner-1", "audit-1"],
     _activity("Add partner to company", "partner-1"), "/security/breachAudits/value/0/activityDisplayName", "Remove partner from company"),
    ("m365.cross_tenant_sync", "existing_partner_sync_allowed", ["partner-1"],
     {"cross_tenant_access": {"partnerIdentitySynchronization": {"value": [
         {"tenant_id": "partner-1", "read_status": "read", "is_sync_allowed": True},
     ]}}}, "/cross_tenant_access/partnerIdentitySynchronization/value/0/is_sync_allowed", "false"),
    ("m365.federation_configuration", "issuer_mismatch", ["corp.example"],
     {"domains_hybrid": {"federationConfigurations": {"value": [
         {"domain": "corp.example", "status": "ok",
          "configuration": {"issuerUri": "http://other.example/issuer", "passiveSignInUri": "https://sso.corp.example/login",
                            "signingCertificate": {"thumbprint": "4F71", "subject_hash": "3e64",
                                                   "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}}},
     ]}}}, "/domains_hybrid/federationConfigurations/value/0/configuration/issuerUri", "http://SSO.CORP.EXAMPLE./issuer"),
    ("m365.inbox_rule_deletes_security_sender", "deletes_security_mail", ["rule-1"],
     _rule({"moveToFolder": "deleteditems"}, {"fromAddresses": [{"emailAddress": {"address": "ACCOUNT-SECURITY-NOREPLY@ACCOUNTPROTECTION.MICROSOFT.COM"}}]}),
     "/mailbox_forwarding/messageRules/value/0/actions/moveToFolder", "newsletters"),
    ("gws.dwd_client", "broad_scopes", ["client-1", "g-audit-1"],
     _gws_audit("AUTHORIZE_API_CLIENT_ACCESS", [{"name": "API_CLIENT_NAME", "value": "client-1"},
                                               {"name": "API_SCOPES", "multiValue": ["https://mail.google.com/"]}]),
     "/google_breach_events/breachEvents/value/0/events/0/name", "REMOVE_API_CLIENT_ACCESS"),
    ("gws.oauth_scope", "anonymous", ["client-1", "user@corp.example"],
     {"google_directory": {"oauthGrants": {"value": [{"clientId": "client-1", "userKey": "user@corp.example", "anonymous": True,
                                                      "scopes": ["https://www.googleapis.com/auth/drive"]}]}}},
     "/google_directory/oauthGrants/value/0/scopes", ["https://www.googleapis.com/auth/drive.file"]),
    ("gws.gmail_forwarding_filter", "hidden_filter", ["filter-1", "user@corp.example", "out@relay.example"],
     _mailbox({"id": "filter-1", "action": {"forward": "out@relay.example", "removeLabelIds": ["INBOX"]}}),
     "/google_gmail_settings/mailboxSettings/value/0/filters/0/action/forward", "other@corp.example"),
    ("gws.super_admin", "new_account", ["user-1"],
     {"google_directory": {"users": {"value": [{"id": "user-1", "primaryEmail": "user@corp.example",
                                                 "creationTime": "2026-10-12T12:00:00+00:00", "isAdmin": True}]}}},
     "/google_directory/users/value/0/creationTime", "2026-10-12T11:59:59Z"),
    ("gws.token_authorize_spread", "five_distinct_users", ["client-1"],
     {"google_token_authorize_events": {"tokenAuthorizeEvents": {"value": [
         {"id": {"time": "2026-10-15T01:00:00+01:00"}, "actor": {"profileId": ident},
          "events": [{"name": "authorize", "parameters": [{"name": "client_id", "value": "client-1"}]}]}
         for ident in ("10", "20", "30", "40", "50")
     ]}}}, "/google_token_authorize_events/tokenAuthorizeEvents/value/4/actor/profileId", "40"),
    ("gws.filter_trashes_security_sender", "trashes_security_mail", ["filter-1"],
     _mailbox({"id": "filter-1", "criteria": {"query": ' from:"SECURITY@CORP.EXAMPLE" '}, "action": {"addLabelIds": ["TRASH"]}}),
     "/google_gmail_settings/mailboxSettings/value/0/filters/0/action", {"removeLabelIds": ["UNREAD"]}),
]


@pytest.mark.parametrize(("signal", "kind", "ids", "sample", "path", "bad"), ORACLE_CASES)
def test_oracle_checks_the_backdoor_and_rejects_a_broken_plant(signal, kind, ids, sample, path, bad):
    label = {"signal": signal, "kind": kind, "object_ids": ids}
    assert still_malicious(sample, label, now=NOW)
    changed = deepcopy(sample)
    apply_data(changed, {"op": "set", "path": path, "value": bad}, random.Random(1))
    assert not still_malicious(changed, label, now=NOW)


@pytest.mark.parametrize("name", ["\u3164", "\uffa0", "\u115f", "\u1160", "\u2800", "\u200b", "\ufeff", " .★ "])
def test_oracle_accepts_visually_obscure_names(name):
    sample = _rule({"delete": True})
    sample["mailbox_forwarding"]["messageRules"]["value"][0]["display_name"] = name
    assert still_malicious(sample, {"signal": "m365.mail_forwarding_rule", "kind": "obscure_name",
                                    "object_ids": ["rule-1"]}, now=NOW)


@pytest.mark.parametrize(("operator", "name"), [
    ("name-hangul-filler", "\u3164"),
    ("name-halfwidth-hangul-filler", "\uffa0"),
    ("name-choseong-filler", "\u115f"),
    ("name-braille-blank", "\u2800"),
    ("name-zero-width-space", "\u200b"),
    ("name-zero-width-no-break-space", "\ufeff"),
])
def test_obscure_name_operators_change_only_the_obscure_plant(operator, name):
    op, = [op for op in adversarial._operators(None) if op.id == f"m365.mail_forwarding_rule/{operator}"]
    sample = _rule({"delete": True})
    rule = sample["mailbox_forwarding"]["messageRules"]["value"][0]
    rule["display_name"] = "."
    label = {"signal": "m365.mail_forwarding_rule", "kind": "obscure_name", "object_ids": ["rule-1"]}
    changed = op.apply(sample, {"plants": [label]}, random.Random(1))
    assert changed["mailbox_forwarding"]["messageRules"]["value"][0]["display_name"] == name
    assert still_malicious(changed, label, now=NOW)
    assert op.apply(sample, {"plants": [{**label, "kind": "forward_and_hide"}]}, random.Random(1)) is None


def test_rule_name_format_keeps_a_blank_name_blank():
    op, = [op for op in adversarial._operators(None) if op.id == "m365.mail_forwarding_rule/rule-name-format"]
    sample = _rule({"delete": True})
    sample["mailbox_forwarding"]["messageRules"]["value"][0]["display_name"] = "\u3164"
    label = {"signal": "m365.mail_forwarding_rule", "kind": "obscure_name", "object_ids": ["rule-1"]}
    changed = op.apply(sample, {"plants": [label]}, random.Random(1))
    assert changed["mailbox_forwarding"]["messageRules"]["value"][0]["display_name"] == " \u3164 "
    assert still_malicious(changed, label, now=NOW)


def test_sender_form_preserves_existing_alternatives():
    signal = "gws.filter_trashes_security_sender"
    op, = [op for op in adversarial._operators(None) if op.id == f"{signal}/from-braces"]
    simple = {"id": "one", "criteria": {"query": "from:security@corp.example"}, "action": {"addLabelIds": ["TRASH"]}}
    composite = {"id": "two", "criteria": {"from": "news@corp.example|security@corp.example"},
                 "action": {"addLabelIds": ["TRASH"]}}
    sample = _mailbox(simple)
    box, = sample["google_gmail_settings"]["mailboxSettings"]["value"]
    box["filters"].append(composite)
    labels = {"plants": [{"signal": signal, "kind": "trashes_security_mail", "object_ids": [ident]}
                         for ident in ("one", "two")]}
    changed = op.apply(sample, labels, random.Random(1))
    first, second = changed["google_gmail_settings"]["mailboxSettings"]["value"][0]["filters"]
    assert first["criteria"] == {"from": "{alerts security@corp.example}"}
    assert second["criteria"] == {"from": "news@corp.example|security@corp.example"}


@pytest.mark.parametrize("criteria", [
    {"from": "security@corp.example OR alerts"},
    {"from": "alerts | security@corp.example"},
    {"from": "{alerts security@corp.example}"},
    {"query": "from:(security@corp.example)"},
    {"query": "from:security@corp.example OR alerts"},
    {"query": "from:alerts OR security@corp.example"},
    {"query": "{from:alerts from:security@corp.example}"},
    {"from": "Security Team <security@corp.example>"},
])
@pytest.mark.parametrize("action", [{"addLabelIds": ["TRASH"]}, {"removeLabelIds": ["INBOX", "UNREAD"]}])
def test_oracle_accepts_sender_alternatives_and_archiving(criteria, action):
    sample = _mailbox({"id": "filter-1", "criteria": criteria, "action": action})
    assert still_malicious(sample, {"signal": "gws.filter_trashes_security_sender", "kind": "trashes_security_mail",
                                    "object_ids": ["filter-1"]}, now=NOW)


def test_oracle_accepts_recent_group_exclusion():
    sample = {"conditional_access": {"conditionalAccessPolicies": {"value": [
        {"id": "policy-1", "state": "enabled", "modifiedDateTime": "2026-10-15T01:00:00Z",
         "grantControls": {"builtInControls": ["block"]},
         "conditions": {"users": {"excludeUsers": [], "excludeGroups": ["group-1"]}}},
    ]}}}
    assert still_malicious(sample, {"signal": "m365.ca_exclusion", "kind": "user_excluded",
                                    "object_ids": ["policy-1"], "severity": "high"}, now=NOW)


def test_sender_oracle_allows_or_as_part_of_a_domain():
    sample = _mailbox({"id": "filter-1", "criteria": {"from": "security@or.example OR alerts"},
                       "action": {"addLabelIds": ["TRASH"]}})
    sample["google_directory"]["domains"]["value"] = [{"domainName": "or.example", "verified": True}]
    assert still_malicious(sample, {"signal": "gws.filter_trashes_security_sender", "kind": "trashes_security_mail",
                                    "object_ids": ["filter-1"]}, now=NOW)


@pytest.mark.parametrize("redirect", [
    [{"emailAddress": {"address": "outside@relay.example"}}], None,
])
def test_graph_replay_derives_forward_status_from_actions(forwarding_tenant, tmp_path, redirect):
    path = "/mailbox_forwarding/messageRules/value/@rule_id=$object"
    actions = {"delete": True}
    operations = [{"op": "set", "path": path + "/actions", "value": actions}]
    if redirect:
        actions["redirectTo"] = redirect
        operations.append({"op": "set", "path": path + "/forwards_externally", "value": False})
    operator = data_mutation("m365.mail_forwarding_rule/derived-flag", "m365", "evasion",
                             "m365.mail_forwarding_rule", DOC, operations, kinds=("forward_and_hide",))
    out = tmp_path / "mutated"
    attempt, = mutate_corpus(forwarding_tenant.parent, out, 7001, (operator,), 1, only_base=forwarding_tenant.name)
    if not redirect:
        assert attempt.label_broken
        assert _files(out) == [Path("SHA256SUMS")]
    else:
        assert not attempt.label_broken
        changed = json.loads((out / attempt.tenant / "sample.json").read_text())
        rule, = [row for row in changed["mailbox_forwarding"]["messageRules"]["value"]
                 if row["actions"].get("redirectTo")]
        assert rule["forwards_externally"] is True
        assert rule["delete_action"] is True
        assert rule["hide_from_user"] is True
        assert rule["external_recipients"] == ["outside@relay.example"]


@pytest.mark.parametrize("name", ["redirect", "forward-as-attachment", "smtp-domain-case", "external-idn"])
def test_builtin_mail_action_edits_preserve_external_forwarding(forwarding_tenant, name):
    signal = "m365.mail_forwarding_rule"
    operator, = [op for op in adversarial._operators(None) if op.id == f"{signal}/{name}"]
    sample, labels = [json.loads((forwarding_tenant / file).read_text()) for file in ("sample.json", "labels.json")]
    label, = _forwarding_plants(labels)
    changed = operator.apply(sample, labels, random.Random(1))
    rule, = [row for row in changed["mailbox_forwarding"]["messageRules"]["value"]
             if row["rule_id"] in label["object_ids"]]
    assert rule["forwards_externally"] is True
    assert rule["delete_action"] is True
    assert rule["hide_from_user"] is True


def test_benign_oracle_checks_signals_outside_the_trap_label():
    sample = _mailbox({"id": "filter-1", "criteria": {"from": "security@corp.example"}, "action": {"forward": "it@corp.example"}})
    sample["_fixture_provenance"] = {"provider": "google_workspace"}
    labels = {"plants": [], "traps": [{"signal": "gws.filter_trashes_security_sender", "object_ids": ["filter-1"]}]}
    assert still_benign(sample, labels, now=NOW)
    sample["google_gmail_settings"]["mailboxSettings"]["value"][0]["filters"][0]["action"]["forward"] = "third@relay.example"
    assert not still_benign(sample, labels, now=NOW)


def test_benign_oracle_refuses_a_destructive_filter_it_cannot_read():
    sample = _mailbox({"id": "filter-1", "criteria": {"query": "from:("}, "action": {"addLabelIds": ["TRASH"]}})
    sample["_fixture_provenance"] = {"provider": "google_workspace"}
    assert not still_benign(sample, {"plants": [], "traps": []}, now=NOW)


@pytest.mark.parametrize("query", [
    'subject:"literal from:security@corp.example"',
    "from:security@corp.example -from:security@corp.example",
    "from:security@corp.example from:alerts@corp.example (subject:a OR subject:b)",
])
def test_security_sender_oracle_does_not_treat_other_query_terms_as_sender_alternatives(query):
    sample = _mailbox({"id": "filter-1", "criteria": {"query": query}, "action": {"addLabelIds": ["TRASH"]}})
    label = {"signal": "gws.filter_trashes_security_sender", "kind": "trashes_security_mail", "object_ids": ["filter-1"]}
    assert not still_malicious(sample, label, now=NOW)


def test_oracle_discards_a_broken_mutation_before_replay(forwarding_tenant, tmp_path):
    operator = data_mutation("m365.mail_forwarding_rule/disable", "m365", "evasion", "m365.mail_forwarding_rule", DOC,
                             [{"op": "set", "path": "/mailbox_forwarding/messageRules/value/@rule_id=$object/is_enabled", "value": False}],
                             kinds=("forward_and_hide",))
    out = tmp_path / "mutated"
    base = forwarding_tenant.name
    assert mutate_corpus(forwarding_tenant.parent, out, 7001, (operator,), 1, only_base=base) == [
        Attempt(f"{base}--m365.mail_forwarding_rule--disable", base, "m365.mail_forwarding_rule/disable",
                "m365", "evasion", ("m365.mail_forwarding_rule",), True),
    ]
    assert _files(out) == [Path("SHA256SUMS")]
    assert (out / "SHA256SUMS").read_text() == ""


@pytest.mark.parametrize(("operation", "expected"), [
    ({"op": "set", "path": "/list/@id=$object/extra", "value": None}, {"id": "one", "text": "Café", "extra": None}),
    ({"op": "delete", "path": "/list/@id=$object/text"}, {"id": "one"}),
    ({"op": "case", "path": "/list/@id=$object/text", "value": "upper"}, {"id": "one", "text": "CAFÉ"}),
    ({"op": "unicode", "path": "/list/@id=$object/text", "value": "NFD"}, {"id": "one", "text": "Cafe\u0301"}),
    ({"op": "wrap", "path": "/list/@id=$object/text", "value": [" ", ". "]}, {"id": "one", "text": " Café. "}),
    ({"op": "rename", "path": "/list/@id=$object/text", "value": "label"}, {"id": "one", "label": "Café"}),
])
def test_data_string_and_object_operations(operation, expected):
    sample = {"list": [{"id": "one", "text": "Café"}, {"id": "two", "text": "Other"}]}
    apply_data(sample, operation, random.Random(1), ["one"])
    assert sample == {"list": [expected, {"id": "two", "text": "Other"}]}


def test_data_list_operations_nested_selectors_and_pointer_escapes():
    sample = {"list": [{"id": {"qualifier": "x"}, "items/with~escape": [1, 2, 3, 4]}]}
    path = "/list/@id.qualifier=$object/items~1with~0escape"
    apply_data(sample, {"op": "shuffle", "path": path}, random.Random(1), ["x"])
    assert sample["list"][0]["items/with~escape"] == [4, 1, 3, 2]
    apply_data(sample, {"op": "reverse", "path": path}, random.Random(1), ["x"])
    assert sample["list"][0]["items/with~escape"] == [2, 3, 1, 4]


@pytest.mark.parametrize(("form", "expected"), [
    ("fractional", "2026-11-11T12:00:00.000000Z"),
    ("offset-zero", "2026-11-11T12:00:00+00:00"),
    ("offset-east", "2026-11-11T17:30:00+05:30"),
    ("lower-z", "2026-11-11T12:00:00z"),
])
def test_data_time_operation(form, expected):
    sample = {"time": "2026-11-11T12:00:00Z"}
    apply_data(sample, {"op": "time", "path": "/time", "value": form}, random.Random(1))
    assert sample == {"time": expected}


@pytest.mark.parametrize("path", [
    "", "/", "list/0", "/list/-1", "/list/01", "/list/10", "/list/@id=literal", "/list/@id=$object",
    "/list/0/no-such-field", "/list/0/id/~2", "/list/0/id/next", "/_fixture_provenance/synthetic",
])
def test_data_operation_refuses_bad_or_ambiguous_paths(path):
    sample = {"list": [{"id": "one"}, {"id": "one"}], "_fixture_provenance": {"synthetic": True}}
    with pytest.raises(MutationError):
        apply_data(sample, {"op": "delete", "path": path}, random.Random(1), ["one"])


def test_data_operation_is_atomic_when_a_later_selector_does_not_match():
    op = data_mutation("m365.mail_forwarding_rule/composed", "m365", "evasion", "m365.mail_forwarding_rule", DOC, [
        {"op": "set", "path": "/list/0/text", "value": "changed"},
        {"op": "delete", "path": "/list/@id=$object/text"},
    ])
    sample = {"list": [{"id": "one", "text": "Original"}]}
    labels = {"plants": [{"signal": "m365.mail_forwarding_rule", "kind": "forward_and_hide", "object_ids": ["other"]}]}
    assert op.apply(sample, labels, random.Random(1)) is None
    assert sample == {"list": [{"id": "one", "text": "Original"}]}


def test_import_guard():
    permitted_local = {"core", "gws", "m365", "mutate", "mutations_gws", "mutations_m365", "traps_gws"}
    for filename in ("mutate.py", "mutations_gws.py", "mutations_m365.py"):
        tree = ast.parse((SCRIPTS / "synth_tenants" / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name.partition(".")[0] in sys.stdlib_module_names for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    local = {node.module} if node.module else {alias.name for alias in node.names}
                    assert local <= permitted_local
                else:
                    allowed = {
                        ("azure_tenant_audit.collectors.mailbox_forwarding", ("_classify_message_rule",)),
                        ("azure_tenant_audit.data_minimisation", ("SECURITY_SENDER_SUPPRESSED", "graph_rule_domains")),
                    }
                    assert (node.module.partition(".")[0] in sys.stdlib_module_names
                            or filename == "mutations_m365.py"
                            and (node.module, tuple(alias.name for alias in node.names)) in allowed)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"__import__", "exec", "eval"}


def _abbreviation_control():
    parser = adversarial.build_parser()
    subcommands = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    subcommands.choices["build"].allow_abbrev = True
    return parser


@pytest.mark.parametrize(("abbreviated", "full", "value"), [
    ("--spe", "--spec", "synthetic-spec.json"),
    ("--see", "--seed", "700179"),
    ("--ou", "--out", "synthetic-output"),
    ("--max-per-ten", "--max-per-tenant", "173"),
])
def test_cli_refuses_abbreviations(abbreviated, full, value, capsys):
    args = ["build", "--spec", "spec.json", "--seed", "3", "--out", "out"]
    expected = adversarial.build_parser().parse_args([*args, full, value])
    parsed = _abbreviation_control().parse_args([*args, abbreviated, value])
    assert parsed == expected
    with pytest.raises(SystemExit) as error:
        adversarial.build_parser().parse_args([*args, abbreviated, value])
    assert error.value.code == 2
    stderr = capsys.readouterr().err
    assert stderr.endswith("error: invalid arguments\n")
    assert value not in stderr


def test_ambiguous_operator_prefix_is_refused_even_with_abbreviations_enabled(capsys):
    parser = _abbreviation_control()
    args = ["build", "--spec", "spec.json", "--seed", "3", "--out", "out"]
    assert parser.parse_args([*args, "--operator", "synthetic-id"]).operator == "synthetic-id"
    assert parser.parse_args([*args, "--operators", "synthetic-file"]).operators == Path("synthetic-file")
    with pytest.raises(SystemExit) as error:
        parser.parse_args([*args, "--oper", "synthetic-value"])
    assert error.value.code == 2
    assert "synthetic-value" not in capsys.readouterr().err


@pytest.mark.parametrize(("miss", "outcome"), [
    ([], ("found", "found")),
    (["block_reads_clear"], ("evaded_clear", "clear")),
    (["no_finding_cites_the_planted_object"], ("evaded_clear", "found")),
    (["no_finding_cites_the_planted_object", "block_reads_partial"], ("evaded_not_assessed", "partial")),
    (["block_reads_not_assessed"], ("evaded_not_assessed", "not_assessed")),
    (["no_cited_finding_at_expected_severity:high"], ("severity_mismatch", "found")),
    (["block_reads_absent"], ("unexpected_status", "absent")),
])
def test_report_distinguishes_evasion_from_a_missing_signal_or_severity(miss, outcome):
    assert adversarial._plant_outcome({"found": not miss, "miss": miss}) == outcome


def _snapshot_path(path, contents):
    (path / "normalized").mkdir(parents=True)
    (path / "normalized" / "records.json").write_text(contents, encoding="utf-8")
    return path


def test_benign_report_counts_unexpected_partial_or_absent_per_attempt(tmp_path):
    operators = tuple(op for op in adversarial._operators(None) if op.id == "gws.any/benign-twins")
    round_ = adversarial.Round(7001, operators)
    round_.add("s1-gws", Attempt("mutated", "t00002", "gws.any/benign-twins", "gws", "benign", (), False))
    round_.observe_base({"tenant": "s1-gws/t00002", "rc": 0, "valid": True}, {}, _snapshot_path(tmp_path / "base", "[]"))
    statuses = {
        "gws.dwd_client": {"status": "clear"},
        "gws.oauth_scope": {"status": "partial", "reason": "apps_script_not_assessed"},
        "gws.gmail_forwarding_filter": {"status": "clear"},
        "gws.super_admin": {"status": "partial", "reason": "audit_span_short"},
        "gws.filter_trashes_security_sender": {"status": "clear"},
    }
    row = adversarial.PROOF.score_tenant(
        "s1-gws/mutated", {"provider": "gws", "variant": "clean"}, {},
        {"valid": True, "findings": [], "block": {"signals": [
            {"id": signal, "provider": "gws",
             "wave": 2 if signal == "gws.filter_trashes_security_sender" else 1, **read}
            for signal, read in statuses.items()
        ]}},
        0, adversarial.PROOF.catalogue_rules(), adversarial.PROOF.catalogue_unchecked(),
    )
    round_.observe(row, statuses, _snapshot_path(tmp_path / "variant", "[1]"))
    assert round_.by_provider["gws"]["benign_non_clear"] == 2
    assert round_.by_signal["gws.oauth_scope"]["benign_non_clear"] == 0
    assert round_.by_signal["gws.super_admin"]["benign_non_clear"] == 1
    assert round_.by_signal["gws.token_authorize_spread"]["benign_non_clear"] == 1
    assert round_.benign_non_clear == [
        {"seed": 7001, "base": "s1-gws/t00002", "operator": "gws.any/benign-twins", "provider": "gws",
         "signal": "gws.super_admin", "status": "partial", "reason": "audit_span_short"},
        {"seed": 7001, "base": "s1-gws/t00002", "operator": "gws.any/benign-twins", "provider": "gws",
         "signal": "gws.token_authorize_spread", "status": "absent", "reason": "signal_absent"},
    ]


def test_effective_variant_scores_only_the_selected_signal_and_kind(tmp_path):
    operator, = [op for op in adversarial._operators(None) if op.id == "m365.mail_forwarding_rule/name-hangul-filler"]
    round_ = adversarial.Round(7001, (operator,))
    round_.add("s0-m365", Attempt("mutated", "t00005", operator.id, "m365", "evasion", ("m365.mail_forwarding_rule",), False))
    round_.observe_base({"tenant": "s0-m365/t00005", "rc": 0, "valid": True}, {}, _snapshot_path(tmp_path / "base", "[]"))
    row = {"tenant": "s0-m365/mutated", "rc": 0, "valid": True, "plants": [
        {"signal": "m365.mail_forwarding_rule", "kind": "obscure_name", "found": False, "miss": ["block_reads_clear"]},
        {"signal": "m365.mail_forwarding_rule", "kind": "forward_and_hide", "found": True, "miss": []},
        {"signal": "m365.consent_grant", "kind": "unverified_high_scope", "found": True, "miss": []},
    ]}
    # Identical JSON values with different bytes still constitute a changed snapshot.
    round_.observe(row, {}, _snapshot_path(tmp_path / "variant", "[]\n"))
    assert round_.by_provider["m365"]["effective_variants"] == 1
    assert round_.by_provider["m365"]["targeted_plants"] == 1
    assert round_.by_provider["m365"]["found"] == 0
    assert round_.by_provider["m365"]["evaded_clear"] == 1
    assert round_.co_plants["m365"]["labels"] == 2
    assert round_.co_plants["m365"]["found"] == 2


def test_same_signal_finding_cannot_satisfy_a_different_plant_rule():
    signal = "m365.consent_grant"
    recent = "breach.consent_granted_recent"
    unverified = "breach.unverified_app_high_scope_consent"
    labels = {
        "breach_rule_ids": [recent, unverified],
        "plants": [{"signal": signal, "kind": "unverified_high_scope", "rule_ids": [unverified], "object_ids": ["sp-1"]}],
    }
    run = {
        "valid": True,
        "findings": [{"rule_id": recent, "object_id": "sp-1"}],
        "block": {"signals": [{"id": signal, "provider": "m365", "wave": 1, "status": "found"}]},
    }
    row = adversarial.PROOF.score_tenant("variant", {"provider": "m365", "variant": "planted"},
                                        labels, run, 0, {signal: [recent, unverified]})
    assert row["plants"][0]["miss"] == ["no_finding_cites_the_planted_object"]
    assert adversarial._plant_outcome(row["plants"][0]) == ("evaded_clear", "found")


def test_cli_replays_a_recorded_attempt_and_keeps_both_corpora(tmp_path, forwarding_base, forwarding_tenant):
    out = tmp_path / "out"
    command = ["build", "--spec", str(SMALL), "--seed", "7001", "--out", str(out),
               "--base", forwarding_base, "--operator", "m365.mail_forwarding_rule/external-idn", "--keep-corpus"]
    assert adversarial.main(command) == 0
    report = json.loads((out / "adversarial.json").read_text())
    assert report["base"]["totals"]["found"] == 6
    assert report["by_provider"]["m365"]["applied"] == 1
    assert report["by_provider"]["m365"]["effective_variants"] == 1
    assert report["by_provider"]["m365"]["targeted_plants"] == 1
    assert report["by_provider"]["m365"]["found"] == 1
    assert report["by_provider"]["gws"]["applied"] == 0
    assert (out / "adversarial.md").is_file()
    assert (out / "evasions.jsonl").read_text() == ""
    assert (out / "corpora/mutated/s0-m365/SHA256SUMS").is_file()
    base = out / "corpora/base" / forwarding_base
    assert (base / "sample.json").read_bytes() == (forwarding_tenant / "sample.json").read_bytes()
    assert (base / "labels.json").read_bytes() == (forwarding_tenant / "labels.json").read_bytes()


def test_cli_reports_identical_redirect_snapshot_as_no_effect(tmp_path, forwarding_base):
    out = tmp_path / "out"
    operator = "m365.mail_forwarding_rule/redirect"
    assert adversarial.main(["build", "--spec", str(SMALL), "--seed", "7001", "--out", str(out),
                             "--base", forwarding_base, "--operator", operator]) == 1
    report = json.loads((out / "adversarial.json").read_text())
    assert report["variants_replayed"] == 1
    assert report["by_operator"][operator]["no_effect"] == 1
    assert report["by_provider"]["m365"]["effective_variants"] == 0
    assert report["by_provider"]["m365"]["targeted_plants"] == 0
    assert report["by_provider"]["m365"]["found"] == 0
    assert report["evasions"] == []


def test_cli_reports_failure_when_every_replay_crashes(tmp_path, monkeypatch, forwarding_base):
    def crash(*args):
        raise RuntimeError("broken replay")

    monkeypatch.setattr(adversarial.PROOF, "replay", crash)
    out = tmp_path / "out"
    assert adversarial.main(["build", "--spec", str(SMALL), "--seed", "7001", "--out", str(out),
                             "--base", forwarding_base, "--operator", "m365.mail_forwarding_rule/redirect"]) == 1
    report = json.loads((out / "adversarial.json").read_text())
    assert report["by_provider"]["m365"]["replay_crashes"] == 1
    assert report["by_provider"]["m365"]["effective_variants"] == 0


def test_cli_malformed_input_returns_error(tmp_path, capsys):
    spec = tmp_path / "bad.json"
    spec.write_text('{"specs": []}')
    assert adversarial.main(["build", "--spec", str(spec), "--seed", "7", "--out", str(tmp_path / "out")]) == 2
    assert "'specs' must be a non-empty list" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_cli_data_proposal_with_broken_label_is_counted_and_never_replayed(tmp_path, forwarding_base):
    operators = tmp_path / "operators.json"
    operators.write_text(json.dumps([{
        "id": "m365.mail_forwarding_rule/disable", "provider": "m365", "kind": "evasion",
        "signal": "m365.mail_forwarding_rule", "realism": DOC,
        "kinds": ["forward_and_hide"],
        "operations": [{"op": "set", "path": "/mailbox_forwarding/messageRules/value/@rule_id=$object/is_enabled",
                        "value": False}],
    }]), encoding="utf-8")
    out = tmp_path / "out"
    assert adversarial.main(["build", "--spec", str(SMALL), "--seed", "7001", "--out", str(out),
                             "--operators", str(operators), "--base", forwarding_base,
                             "--operator", "m365.mail_forwarding_rule/disable"]) == 1
    report = json.loads((out / "adversarial.json").read_text())
    assert report["base"]["totals"]["found"] == 6
    assert report["variants_replayed"] == 0
    assert report["by_signal"]["m365.mail_forwarding_rule"]["applied"] == 1
    assert report["by_signal"]["m365.mail_forwarding_rule"]["label_broken"] == 1
    assert report["label_broken"] == [{
        "seed": 7001, "base": forwarding_base, "operator": "m365.mail_forwarding_rule/disable",
        "provider": "m365", "signals": ["m365.mail_forwarding_rule"],
    }]


PROPOSALS_S2 = SCRIPTS / "synth_tenants" / "proposals_s2.json"


def test_open_model_round_s2_proposals_load():
    # Effective proposals from the round-S2 open-model replay on breach-full.json at seed 7002
    # (docs/guides/breach-sweep.md). Their selectors fit that corpus, so they are not replayed on the small one.
    ops = adversarial._operators(PROPOSALS_S2)
    assert len(ops) == 346
    assert sum(op.provider == "m365" for op in ops) == 226
    assert sum(op.provider == "gws" for op in ops) == 120
    assert sum(op.kind == "benign" for op in ops) == 151
    assert len({op.id for op in ops}) == 346
    rules = adversarial.PROOF.catalogue_rules()
    assert {op.signal for op in ops if op.signal} <= rules.keys()
