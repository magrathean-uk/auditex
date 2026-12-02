"""Exercise unreadable evidence and catalogue changes against the GWS replay vectors."""
from __future__ import annotations

import json
from copy import deepcopy

import pytest
from test_gws_value_rules_replay import VECTORS

from azure_tenant_audit.value_rules import gws

_ANSWERED_VECTORS = [v for v in VECTORS if v["verdict"] in {"met", "not_met"}]
_TWO_STEP_PREFIX = "security_two_step_verification_"
_TWO_STEP_PREDICATES = {
    "GWS.COMMONCONTROLS.1.1v1": "enforcement_factor",
    "GWS.COMMONCONTROLS.1.2v1": None,
    "GWS.COMMONCONTROLS.1.3v1": "enforcement_factor",
    "GWS.COMMONCONTROLS.1.4v1": "grace_period",
    "GWS.COMMONCONTROLS.1.5v1": "device_trust",
}
_TWO_STEP_EXTRA_SECTIONS = {"enforcement_factor", "grace_period", "device_trust"}

# The cited vectors deliberately carry extra evidence. Pin the precise paths whose malformed values can leave
# the independent proof intact, including off services, unused branches and lower-ranked settings (design §8.2).
_IGNORED_POLICY_PATHS = {
    "lists-c131-sub-ou-ignored": ((7, "sort_order"), (7, "value")),
    "lists-c131-user-rule-ignored": ((7, "value", "state"),),
    "lists-g14-sub-ou-ignored": ((2, "sort_order"), (2, "value")),
    "lists-g17-sub-ou-off": ((3, "sort_order"), (3, "value"), (4, "sort_order"), (4, "value")),
    "lists-g181-bypass-off": ((1, "sort_order"), (1, "value"), (2, "value", "ruleStates", 1, "enabled")),
    "lists-g181-list-disabled": ((1, "value", "emailAddressList", 0, "domain_entry_count"),
                                 (1, "value", "emailAddressList", 0, "entry_count"),
                                 (2, "value", "ruleStates", 1, "enabled")),
    "lists-g181-max-map-merge": ((1, "sort_order"), (1, "value"), (2, "value", "ruleStates", 1, "enabled"),
                                 (4, "value", "spamOverride", 0, "bypassSelectedSenders")),
    "lists-g181-met": ((1, "value", "emailAddressList", 1, "domain_entry_count"),
                       (1, "value", "emailAddressList", 1, "entry_count"), (2, "value", "ruleStates", 2, "enabled")),
    "lists-g181-override-disabled": ((1, "sort_order"), (1, "value"), (2, "value", "ruleStates", 1, "enabled"),
                                    (2, "value", "ruleStates", 2, "enabled")),
    "lists-g182-bypass-only": ((1, "sort_order"), (1, "value"), (2, "value", "ruleStates", 1, "enabled"),
                               (3, "value", "spamOverride", 0, "bypassSelectedSenders"),
                               (3, "value", "spamOverride", 0, "bypassSenderAllowlist")),
    "lists-g182-flag-off": ((1, "sort_order"), (1, "value"), (2, "value", "ruleStates", 1, "enabled")),
    "lists-g182-met": ((1, "value", "emailAddressList", 1, "domain_entry_count"),
                       (1, "value", "emailAddressList", 1, "entry_count")),
    "multi-drive12-own-not-inherited": ((2, "value", "allowReceivingFilesOutsideAllowlistedDomains"),),
    "multi-drive13-disallowed": ((1, "value", "warnForExternalSharing"),
                                (1, "value", "warnForSharingOutsideAllowlistedDomains")),
    "multi-drive13-other-branch": ((1, "value", "warnForExternalSharing"),),
    "multi-drive13-sub-off": ((2, "sort_order"), (2, "value", "warnForExternalSharing")),
    "multi-drive13-sub-wrong-branch": ((2, "value", "warnForExternalSharing"),),
    "multi-drive14-merge-max": ((2, "value", "allowNonGoogleInvites"),),
    "multi-drive15-sub-field-disallowed": ((2, "value", "allowPublishingFiles"),),
    "multi-drive31-top-off-explicit-good": ((2, "sort_order"), (2, "value", "allowUsersToManageUpdate")),
    "multi-gmail55-sub-off": ((3, "sort_order"), (3, "value", "encryptedAttachmentProtectionConsequence")),
    "multi-groups41-other-field": ((1, "value", "collaborationCapability"),),
    "setting-GMAIL.1.1-default-is-not-applied-to-a-sub-ou": ((2, "value", "note"),),
    "setting-GMAIL.5.1-sub-ou-with-service-off-is-skipped": ((3, "sort_order"),
                                                          (3, "value", "enableEncryptedAttachmentProtection")),
    "setting-GMAIL.7.5-d4-groups-field-compliant": ((1, "value", "detectDomainSpoofingFromUnauthenticatedSenders"),),
}


def _outside_proof(vector, path):
    policy, case = vector["policy"], vector["vector_id"]
    if path == ("gws_tenant", "as_of"):
        return policy not in _TWO_STEP_PREDICATES
    if path[:2] == ("gws_policies", "policies") and len(path) >= 4 and path[3] != "section":
        if policy in _TWO_STEP_PREDICATES:
            row = vector["sections"]["gws_policies"]["policies"][path[2]]
            return (row["section"].startswith(_TWO_STEP_PREFIX)
                    and row["section"].removeprefix(_TWO_STEP_PREFIX) in
                    _TWO_STEP_EXTRA_SECTIONS - {_TWO_STEP_PREDICATES[policy]})
        return any(path[2:2 + len(prefix)] == prefix for prefix in _IGNORED_POLICY_PATHS.get(case, ()))
    if path[:2] == ("gws_dns", "domains") and len(path) >= 4:
        if policy in {"GWS.GMAIL.2.1v1", "GWS.GMAIL.3.1v1"}:
            domain = vector["sections"]["gws_dns"]["domains"][path[2]]
            if domain["alias"] is True and path[3] != "alias":
                return True
        return policy == "GWS.GMAIL.2.1v1" and path[3] == "spf"
    if policy == "GWS.COMMONCONTROLS.6.2v1":
        return path in {("gws_admins", "privileged"), ("gws_admins", "memberships_complete")}
    if case in {"sso-group-off-over-ou-saml", "sso-nearest-ancestor-off", "sso-other-group-ignored",
                "sso-own-ou-wins", "sso-sibling-ou-ignored"}:
        return path == ("gws_sso", "assignments", 0, "sso_mode")
    if case == "events-cc-2-1-met":
        # This tenant-wide event is keyed by event name rather than a setting or OU identifier.
        return path[:3] == ("gws_setting_events", "events", 0) and path[3:] in {("setting",), ("unit",)}
    if case == "events-gemini-1-1-off-leaf-unreadable":
        return path in {("gws_setting_events", "events", 1, "new_value"), ("gws_setting_events", "events", 1, "time")}
    return False


def _leaves(value, path=()):
    if isinstance(value, dict) and value:
        for key, item in value.items():
            yield from _leaves(item, (*path, key))
    elif isinstance(value, list) and value:
        for index, item in enumerate(value):
            yield from _leaves(item, (*path, index))
    else:
        yield path, value


def _mutations(value):
    for label, replacement in (
        ("null", None), ("wrong type", False if value is None or isinstance(value, str) else "unreadable"),
        ("blank string", " "), ("empty container", {} if isinstance(value, list) else []),
    ):
        if type(replacement) is not type(value) or replacement != value:
            yield label, replacement


@pytest.mark.parametrize("vector", _ANSWERED_VECTORS, ids=[v["vector_id"] for v in _ANSWERED_VECTORS])
def test_unreadable_leaf_cannot_create_or_sustain_met_on_affected_evidence(vector):
    sections = deepcopy(vector["sections"])
    survived = []
    for path, value in _leaves(vector["sections"]):
        parent = sections
        for key in path[:-1]:
            parent = parent[key]
        for label, replacement in _mutations(value):
            parent[path[-1]] = replacement
            answer = gws.assess(vector["policy"], sections)
            if answer["verdict"] == "met" and (vector["verdict"] == "not_met" or not _outside_proof(vector, path)):
                survived.append((path, label))
        parent[path[-1]] = value
    assert not survived


# Mutate one real row per fragment. Each selected replay vector must distinguish the mutant from the shipped rule.
@pytest.mark.parametrize(("fragment", "vector_id", "change"), [
    ("dns", "dns-4-1-25", lambda params: params.update(domains="primary_and_secondary")),
    ("events", "events-gemini-1-1-off-everywhere", lambda params: params.pop("service")),
    ("identity", "twosv-11-factor-no-telephony", lambda params: params.update(check="no_telephony")),
    ("lists", "lists-c102-not-met", lambda params: params["scopes"].remove("CHAT_HIGH_RISK")),
    ("multi", "multi-gmail55-off", lambda params: params.update(service=None)),
    ("setting-collab", "setting-collab-DRIVEDOCS.1.1-met", lambda params: params["value"].remove("DISALLOWED")),
    ("setting-core", "setting-GMAIL.1.1-not-applicable", lambda params: params.update(service=None)),
], ids=["dns", "events", "identity", "lists", "multi", "setting-collab", "setting-core"])
def test_fragment_mutant_breaks_a_replay_expectation(fragment, vector_id, change, monkeypatch):
    [vector] = [v for v in VECTORS if v["vector_id"] == vector_id]
    policy, sections = vector["policy"], vector["sections"]
    assert gws.assess(policy, deepcopy(sections))["verdict"] == vector["verdict"]
    config = gws.catalogue
    path = f"configs/scuba-gws-rules-{fragment}.json"

    def read(name):
        text = config.open_text_resource(name)
        if name != path:
            return text
        payload = json.loads(text)
        change(payload["policies"][policy]["params"])
        return json.dumps(payload)

    mutated = config._load(read)
    monkeypatch.setattr(config, "catalogue", lambda: mutated)
    assert gws.assess(policy, deepcopy(sections))["verdict"] != vector["verdict"]


# W08: sub-read state carried through rule evaluation, on the recorded DEC-212 cases. A missing or failed required
# member never justifies met; a proven violation survives unrelated unavailable input. Each answer is asserted as
# (verdict, reason code, cell, cited sections).
_TENANT = {"as_of": "2026-11-25T12:00:00Z", "top_unit": "ou:root", "org_units": {"ou:root": None, "ou:a": "ou:root"},
           "complete": True}
_GMAIL_ON = {"unit": "ou:root", "unit_kind": "org_unit", "section": "gmail_service_status", "sort_order": 1,
             "value": {"serviceState": "ENABLED"}}
_FORWARDING_OFF = {"unit": "ou:root", "unit_kind": "org_unit", "section": "gmail_auto_forwarding", "sort_order": 1,
                   "value": {"enableAutoForwarding": False}}
_GROUPS_ON = {"unit": "ou:root", "unit_kind": "org_unit", "section": "groups_for_business_service_status",
              "sort_order": 1, "value": {"serviceState": "ENABLED"}}
# The record a bundle written before equal-ranked merge policies merged per field holds for the tied Groups scope
# (rank 2 review finding 6, 30 November): the scope without a rank or a value.
_GROUPS_TIED = {"unit": "ou:root", "unit_kind": "org_unit", "section": "groups_for_business_groups_sharing",
                "sort_order": None}
_POLICY_CITES = ["gws_tenant", "gws_policies"]
_GMAIL_MET = ("met", "no_unit_violates", "no_unit_violates", _POLICY_CITES)
_GMAIL_UNUSABLE = ("not_assessed", "data_unusable_setting_value", "setting_value_unusable", _POLICY_CITES)


def _gmail(*policies, complete=True):
    return {"gws_tenant": deepcopy(_TENANT), "gws_policies": {"complete": complete, "policies": deepcopy(list(policies))}}


def _said(policy, sections):
    answer = gws.assess(policy, sections)
    return answer["verdict"], answer["reason_code"], answer["cell"], answer["cited_sections"]


def test_w08_an_older_bundle_keeps_its_gmail_met_beside_a_tied_groups_scope():
    sections = _gmail(_GMAIL_ON, _FORWARDING_OFF, _GROUPS_ON, _GROUPS_TIED)
    assert _said("GWS.GMAIL.11.1v1", sections) == _GMAIL_MET
    assert _said("GWS.GROUPS.1.2v1", sections) == _GMAIL_UNUSABLE


@pytest.mark.parametrize(("policies", "complete", "expected"), [
    ((_GMAIL_ON, _FORWARDING_OFF), True, _GMAIL_MET),
    # Equal-ranked records that agree decide; records that disagree at the deciding rank tie (D11).
    ((_GMAIL_ON, _FORWARDING_OFF, _FORWARDING_OFF), True, _GMAIL_MET),
    ((_GMAIL_ON, _FORWARDING_OFF, {**_FORWARDING_OFF, "value": {"enableAutoForwarding": True}}), True,
     _GMAIL_UNUSABLE),
    # A complete read without the setting: ScubaGoggles' pinned default (forwarding on) applies to the top unit.
    ((_GMAIL_ON,), True, ("not_met", "unit_violates", "unit_violates", _POLICY_CITES)),
    ((_GMAIL_ON, _FORWARDING_OFF), False,
     ("not_assessed", "data_unavailable_policy_read_incomplete", "policy_read_incomplete", _POLICY_CITES)),
    # The setting's own read failed: no rank, no value.
    ((_GMAIL_ON, {key: value for key, value in _FORWARDING_OFF.items() if key != "value"} | {"sort_order": None}),
     True, _GMAIL_UNUSABLE),
    ((_GMAIL_ON, {**_FORWARDING_OFF, "value": {"enableAutoForwarding": "false"}}), True, _GMAIL_UNUSABLE),
], ids=["complete", "equal-ranked-agree", "equal-ranked-tie", "absent-default", "read-incomplete", "member-failed",
        "member-malformed"])
def test_w08_gmail_answers_on_complete_missing_and_malformed_input(policies, complete, expected):
    assert _said("GWS.GMAIL.11.1v1", _gmail(*policies, complete=complete)) == expected


@pytest.mark.parametrize("marker", [
    {"collection_status": "not_collected"}, {"status": "failed"}, {"error": "Forbidden"},
    {"error_class": "insufficient_permissions"}, {"read_state": "failed"}, {"complete": False},
], ids=["not_collected", "status", "error", "error_class", "read_state", "complete"])
def test_w08_a_policy_member_carrying_a_read_failure_is_not_a_value(marker):
    """A failed read is unknown even when a value is present (output contract, evidence eligibility): an entry with any
    field outside the projection's own five is no evidence for its unit and setting, never a met."""
    assert _said("GWS.GMAIL.11.1v1", _gmail(_GMAIL_ON, {**_FORWARDING_OFF, **marker})) == _GMAIL_UNUSABLE
    # A violation read in another unit still decides beside it.
    violation = {**_FORWARDING_OFF, "unit": "ou:a", "value": {"enableAutoForwarding": True}}
    assert _said("GWS.GMAIL.11.1v1", _gmail(_GMAIL_ON, {**_FORWARDING_OFF, **marker}, violation)) == (
        "not_met", "unit_violates", "unit_violates", _POLICY_CITES)


_SSO_CITES = ["gws_tenant", "gws_admins", "gws_sso"]
_SAML_A = {"target": "ou:a", "sso_mode": "SAML_SSO"}
_P1_A = {"user": "p1", "org_unit": "ou:a", "groups": []}
_P2_ROOT = {"user": "p2", "org_unit": "ou:root", "groups": []}
# The projection's unplaceable privileged entry: the role inventory could not be read (or the account's OU cannot be
# placed), so an account is privileged that no placed row shows.
_UNRESOLVED = {"user": "user:unresolved", "org_unit": None, "groups": []}


def _sso(privileged, assignments, *, memberships_complete=True, count=1):
    return {"gws_tenant": deepcopy(_TENANT),
            "gws_admins": {"complete": True, "super_admin_count": count, "privileged": deepcopy(privileged),
                           "memberships_complete": memberships_complete},
            "gws_sso": {"complete": True, "assignments": deepcopy(assignments)}}


@pytest.mark.parametrize(("privileged", "assignments", "memberships_complete", "expected"), [
    ([_P1_A], [_SAML_A], True,
     ("not_met", "admin_uses_external_sso", "admin_uses_external_sso", _SSO_CITES)),
    ([_P2_ROOT], [_SAML_A], True,
     ("met", "admins_use_google_sign_in", "admins_use_google_sign_in", _SSO_CITES)),
    # An unresolved privileged account: a proven external-SSO admin still decides; otherwise nothing is met.
    ([_P1_A, _UNRESOLVED], [_SAML_A], True,
     ("not_met", "admin_uses_external_sso", "admin_uses_external_sso", _SSO_CITES)),
    # The unresolved entry alone stands for an unreadable role inventory, not an OU fault (review P1 M1).
    ([_P2_ROOT, _UNRESOLVED], [_SAML_A], True,
     ("not_assessed", "data_unavailable_user_read_incomplete", "user_read_incomplete", ["gws_admins"])),
    # A named account whose OU cannot be placed keeps the lineage reason beside the unresolved entry.
    ([_P2_ROOT, {"user": "p3", "org_unit": None, "groups": []}, _UNRESOLVED], [_SAML_A], True,
     ("not_assessed", "data_unavailable_org_unit_lineage", "lineage_unresolved", ["gws_tenant", "gws_admins"])),
    # A named account whose OU cannot be placed: an external assignment on its group proves the violation, as group
    # assignments take precedence over any OU (SG:scubagoggles/rego/Commoncontrols.rego:1031-1042); it is never read as
    # signing in with Google.
    ([_P2_ROOT, {"user": "p3", "org_unit": None, "groups": ["group:g1"]}],
     [_SAML_A, {"target": "group:g1", "sso_mode": "OIDC_SSO"}], True,
     ("not_met", "admin_uses_external_sso", "admin_uses_external_sso", _SSO_CITES)),
    ([_P2_ROOT, {"user": "p3", "org_unit": None, "groups": ["group:g1"]}],
     [_SAML_A, {"target": "group:g1", "sso_mode": "SSO_OFF"}], True,
     ("not_assessed", "data_unavailable_org_unit_lineage", "lineage_unresolved", ["gws_tenant", "gws_admins"])),
    ([_P2_ROOT, {"user": "p3", "org_unit": None, "groups": []}], [_SAML_A], True,
     ("not_assessed", "data_unavailable_org_unit_lineage", "lineage_unresolved", ["gws_tenant", "gws_admins"])),
    # Rank 2 review finding 5: failed member rows leave memberships incomplete and the projection passes no groups.
    # An empty group list read that way is no evidence: with a group-targeted assignment nothing decides.
    ([_P2_ROOT], [{"target": "group:g1", "sso_mode": "SAML_SSO"}], False,
     ("not_assessed", "data_unavailable_membership_incomplete", "membership_incomplete", ["gws_admins", "gws_sso"])),
    ([_P1_A], [_SAML_A, {"target": "group:g1", "sso_mode": "SSO_OFF"}], False,
     ("not_assessed", "data_unavailable_membership_incomplete", "membership_incomplete", ["gws_admins", "gws_sso"])),
    # No group is targeted, so memberships cannot change any account's assignment.
    ([_P1_A], [_SAML_A], False,
     ("not_met", "admin_uses_external_sso", "admin_uses_external_sso", _SSO_CITES)),
    # Malformed privileged entries prove nothing, whatever else is read.
    ([_P1_A, {"user": "p3", "org_unit": 7, "groups": []}], [_SAML_A], True,
     ("not_assessed", "data_unusable_section_shape", "section_shape_unusable", _SSO_CITES)),
    ([_P2_ROOT, {**_P1_A, "status": "failed"}], [_SAML_A], True,
     ("not_assessed", "data_unusable_section_shape", "section_shape_unusable", _SSO_CITES)),
], ids=["complete-violates", "complete-met", "unresolved-beside-violation", "unresolved-alone", "unresolved-beside-unplaced",
        "unplaced-group-saml",
        "unplaced-group-google", "unplaced-no-group", "members-failed-group-target", "members-failed-google-group",
        "members-failed-no-group-target", "malformed-ou", "failure-marker"])
def test_w08_cc_6_1_answers_on_complete_missing_and_malformed_members(privileged, assignments, memberships_complete,
                                                                     expected):
    sections = _sso(privileged, assignments, memberships_complete=memberships_complete)
    assert _said("GWS.COMMONCONTROLS.6.1v1", sections) == expected
