"""Fields that switch a whole object off, and settings that reach a unit from a unit between it and the top one.

The replay vectors reach every catalogue cell, but a field no rule reads leaves no trace in them. Each case here takes
a stored vector that answers met and changes that one input only: the answer must then leave met. A new section with
such a field belongs in ``SWITCHES``.
"""
from __future__ import annotations

import json
import lzma
from collections import defaultdict
from copy import deepcopy
from pathlib import Path

import pytest

from azure_tenant_audit.value_rules import assess, gws
from azure_tenant_audit.value_rules.gws.catalogue import catalogue

FIXTURES = Path(__file__).parent / "fixtures"
CA = [f"MS.AAD.{number}" for number in
      ("1.1v1", "2.1v1", "2.3v1", "3.1v1", "3.2v2", "3.6v1", "3.7v1", "3.8v1", "3.9v1", "9.1v1")]
SAFE_LINKS = [f"MS.SECURITYSUITE.7.{number}v1" for number in (1, 2, 3)]
PHISH = [f"MS.SECURITYSUITE.2.{number}v1" for number in (1, 2, 3, 4)]
DLP = [f"MS.SECURITYSUITE.3.{number}v1" for number in (1, 2, 3, 4)]
MALWARE = [f"MS.SECURITYSUITE.1.{number}v1" for number in (1, 2)]
SPAM = [f"MS.SECURITYSUITE.6.{number}v1" for number in (1, 2)]
# (section, path to the object that holds the switch, the switch, its value when off, the policies that depend on it)
SWITCHES = [
    ("default_app_management_policy", (), "IsEnabled", False, ["MS.AAD.5.5v1", "MS.AAD.5.6v1", "MS.AAD.5.7v1"]),
    ("safe_attachment_policies", (), "Enable", False, ["MS.SECURITYSUITE.1.3v1"]),
    ("safe_attachment_rules", (), "State", "Disabled", ["MS.SECURITYSUITE.1.3v1"]),
    ("conditional_access_policies", (), "State", "disabled", CA),
    ("conditional_access_policies", (), "State", "enabledForReportingButNotEnforced", CA),
    ("anti_malware_rules", (), "State", "Disabled", MALWARE),
    ("anti_phish_policies", (), "Enabled", False, PHISH),
    ("anti_phish_rules", (), "State", "Disabled", PHISH),
    ("hosted_content_filter_rules", (), "State", "Disabled", SPAM),
    ("safe_links_rules", (), "State", "Disabled", SAFE_LINKS),
    ("protection_policy_rules", (), "State", "Disabled", [*MALWARE, *PHISH, *SPAM, *SAFE_LINKS]),
    ("atp_policy_rules", (), "State", "Disabled", ["MS.SECURITYSUITE.1.3v1", *PHISH[:3], *SAFE_LINKS]),
    ("dlp_compliance_policies", (), "Enabled", False, DLP),
    ("dlp_compliance_policies", (), "Mode", "TestWithoutNotifications", DLP),
    ("dlp_compliance_rules", (), "Disabled", True, DLP),
    ("protection_alerts", (), "Disabled", True, ["MS.SECURITYSUITE.4.1v1"]),
    ("dkim_config", (), "Enabled", False, ["MS.EXO.3.1v1"]),
    ("transport_rule", (), "State", "Disabled", ["MS.EXO.7.1v1"]),
    ("transport_rule", (), "Mode", "Audit", ["MS.EXO.7.1v1"]),
    ("tenant_isolation", ("properties",), "isDisabled", True, ["MS.POWERPLATFORM.3.1v1"]),
]


@pytest.fixture(scope="module")
def met_vectors() -> dict[str, list[dict]]:
    found = defaultdict(list)
    for path in sorted((FIXTURES / "value-rules").glob("vectors-*.jsonl.xz")):
        with lzma.open(path, "rt", encoding="utf-8") as source:
            for line in source:
                vector = json.loads(line)
                if vector["rule_verdict"] == "met":
                    found[vector["policy"]].append(vector["sections"])
    return found


def _switched(sections: dict, section: str, path: tuple[str, ...], field: str, value) -> dict | None:
    """Set the switch on every object in the section. Return None when this would leave the input unchanged."""
    changed, hit = deepcopy(sections), False
    missing = object()
    for item in changed.get(section) if isinstance(changed.get(section), list) else ():
        for step in path:
            item = item.get(step) if isinstance(item, dict) else None
        if not isinstance(item, dict):
            continue
        previous = item.get(field, missing)
        if type(previous) is not type(value) or previous != value:
            item[field], hit = value, True
    return changed if hit else None


@pytest.mark.parametrize(("section", "path", "field", "off", "policy"), [
    pytest.param(section, path, field, off, policy, id=f"{policy}-{section}-{field}-{off}")
    for section, path, field, off, policies in SWITCHES for policy in policies])
def test_a_switched_off_object_never_meets_the_policy(section, path, field, off, policy, met_vectors):
    turned = 0
    for sections in met_vectors[policy]:
        changed = _switched(sections, section, path, field, off)
        if changed is None or assess(policy, sections)["verdict"] != "met":
            continue
        if assess(policy, changed)["verdict"] == "met":
            continue  # another object of the tenant still meets the policy
        turned += 1
        null_switch = _switched(sections, section, path, field, None)
        assert null_switch is not None
        assert assess(policy, null_switch)["verdict"] != "met"
    assert turned


def test_switch_guard_rejects_no_change_and_a_rule_that_never_passes(monkeypatch):
    section, policy = "safe_links_rules", "MS.SECURITYSUITE.7.1v1"
    already_off = {section: [{"State": "Disabled"}]}
    enabled = {section: [{"State": "Enabled"}]}
    assert _switched(already_off, section, (), "State", "Disabled") is None
    assert _switched(enabled, section, (), "State", "Disabled") == already_off
    monkeypatch.setitem(globals(), "assess", lambda *_: {"verdict": "not_assessed"})
    with pytest.raises(AssertionError):
        test_a_switched_off_object_never_meets_the_policy(section, (), "State", "Disabled", policy, {policy: [enabled]})


TOP = "ou:root"
# Every policy on settings that a service gates. The event and identity rules have nested units in their own tests.
SERVICE_POLICIES = sorted(
    [policy for policy, row in catalogue()["policies"].items()
     if row["kind"] in {"setting", "settings_multi"} and row["params"]["service"]]
    + ["GWS.GMAIL.17.1v1", "GWS.GMAIL.18.1v1", "GWS.GMAIL.18.3v1"])


@pytest.fixture(scope="module")
def unit_settings() -> dict[str, list[list[dict]]]:
    """Per policy, the settings that each stored vector gives one unit, the service states left out."""
    found = defaultdict(list)
    for path in sorted((FIXTURES / "gws-value-rules").glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            vector = json.loads(line)
            if vector["policy"] not in SERVICE_POLICIES or vector["verdict"] not in {"met", "not_met"}:
                continue
            by_unit = defaultdict(list)
            for row in vector["sections"]["gws_policies"]["policies"]:
                if not row["section"].endswith("_service_status"):
                    by_unit[row["unit"]].append({**row, "unit_kind": "org_unit"})
            found[vector["policy"]].extend(by_unit.values())
    return found


@pytest.mark.parametrize("policy", SERVICE_POLICIES)
def test_a_setting_on_the_unit_between_reaches_the_unit_below(policy, unit_settings):
    """The unit between has the service off, so only the unit below, which inherits from it, shows the violation."""
    service = f"{catalogue()['policies'][policy]['params']['service']}_service_status"

    def answer(parents: dict, states: dict, settings: list[dict]) -> str:
        rows = [{"unit": unit, "unit_kind": "org_unit", "section": service, "sort_order": 1,
                 "value": {"serviceState": state}} for unit, state in states.items()]
        return gws.assess(policy, {
            "gws_tenant": {"as_of": "2026-11-25T12:00:00Z", "top_unit": TOP, "org_units": parents, "complete": True},
            "gws_policies": {"complete": True, "policies": [*settings, *rows]}})["verdict"]

    def on(unit: str, settings: list[dict]) -> list[dict]:
        return [{**row, "unit": unit} for row in settings]

    good = next(on(TOP, item) for item in unit_settings[policy]
                if answer({TOP: None}, {TOP: "ENABLED"}, on(TOP, item)) == "met")
    two = {TOP: None, "ou:between": TOP}
    settings = next([*good, *on("ou:between", item)] for item in unit_settings[policy]
                    if answer(two, {TOP: "ENABLED"}, [*good, *on("ou:between", item)]) == "not_met")
    states = {TOP: "ENABLED", "ou:between": "DISABLED", "ou:below": "ENABLED"}
    assert answer({**two, "ou:below": TOP}, states, settings) == "met"
    assert answer({**two, "ou:below": "ou:between"}, states, settings) == "not_met"
