"""What a run knows about Conditional Access policy plans (Graph beta, preview): is a rule of one enabled?

Microsoft Entra evaluates the rules of a policy plan beside the Conditional Access policies: every applicable policy and
every applicable rule must be satisfied. A plan has no state of its own, its rules carry one. Auditex reads the plans and
the state of each rule and never judges what a rule requires, so this module answers one question, and both answer paths
(the identity control verdicts and the evidence of the SCuBA value rules) read it here:

* a rule only adds requirements, so a positive answer from the policies stands whatever the plans hold;
* a negative answer stands only when no enabled rule can hold the requirement that no policy sets
  (:attr:`PolicyPlans.withholds_negative`);
* "nothing locks the emergency-access accounts out" stands only when the run read that no rule is enabled
  (:attr:`PolicyPlans.withholds_clear`).

A run from before the plans were read carries neither raw section (``not_collected``). Its negative answers stay as they
were given, with a limitation that says so: they cannot become an untrue pass. A clear break-glass check is a pass, so it
is not assessed on such a run. Nothing here performs I/O.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .collection_gaps import (
    REASON_POLICY_PLANS_NOT_OFFERED as NOT_OFFERED_REASON,
)
from .collection_gaps import section_was_cut

# The raw sections of the ``conditional_access`` collector.
PLANS = "conditionalAccessPlans"
PLAN_RULES = "conditionalAccessPlanRules"

STATE_NOT_COLLECTED = "not_collected"
STATE_NOT_OFFERED = "not_offered"
STATE_NO_ENABLED_RULE = "no_enabled_rule"
STATE_ENABLED_RULE = "enabled_rule"
STATE_RULE_STATE_UNKNOWN = "rule_state_unknown"
STATE_TRUNCATED = "truncated"
STATE_NOT_READ = "not_read"
# The readings that show no enabled rule. No other state supports a negative or a clear answer.
CLEAR_STATES = frozenset({STATE_NOT_OFFERED, STATE_NO_ENABLED_RULE})
STATES = CLEAR_STATES | {
    STATE_NOT_COLLECTED, STATE_ENABLED_RULE, STATE_RULE_STATE_UNKNOWN, STATE_TRUNCATED, STATE_NOT_READ,
}

# The states of a rule as Graph spells them: the one that Entra enforces, and the two that it does not. Any other value is a
# state not known.
_RULE_ENABLED = "enabled"
_RULE_NOT_ENFORCED = frozenset({"disabled", "enabledForReportingButNotEnforced"})
# Graph's answer for a URL segment that it does not serve, with HTTP 400 or 404. It has to name the plan segment and hold
# nothing else: any other 400 or 404 (a wrong query, a missing object, a proxy's page) is a read that failed.
_SEGMENT_NOT_SERVED = re.compile(r"resource not found for the segment 'plans'\.?", re.IGNORECASE)
_NOT_SERVED_CLASSES = frozenset({"bad_request", "resource_not_found"})
# The normaliser's view of a list that was cut also carries this error class.
_INCOMPLETE = "incomplete_evidence"
_NAMED_PLANS_LIMIT = 10

_SENTENCES = {
    STATE_ENABLED_RULE: (
        "A Conditional Access policy plan (preview) has an enabled rule. Microsoft Entra applies it beside the policies and "
        "Auditex does not judge what it requires, so the rule may set the control that no policy sets."
    ),
    STATE_RULE_STATE_UNKNOWN: (
        "The state of a rule of a Conditional Access policy plan (preview) could not be read, so an enabled rule may set the "
        "control that no policy sets."
    ),
    STATE_TRUNCATED: (
        "The Conditional Access policy plans (preview) or their rules were not read to the last row, so an enabled rule may set "
        "the control that no policy sets."
    ),
    STATE_NOT_READ: (
        "The Conditional Access policy plans (preview) or their rules could not be read, so an enabled rule may set the control "
        "that no policy sets."
    ),
}
NOT_COLLECTED_LIMITATION = (
    "The run did not read the Conditional Access policy plans (preview), so a control that only an enabled rule of a plan "
    "sets is not seen."
)


@dataclass(frozen=True)
class PolicyPlans:
    """The reading of one run. ``affected_plans``: the plans behind a state that is not clear, as (id, name, enabled rules)."""

    state: str = STATE_NOT_COLLECTED
    plan_count: int = 0
    enabled_rule_count: int = 0
    affected_plans: tuple[tuple[str, str | None, int], ...] = ()
    error_class: str | None = None

    @property
    def withholds_negative(self) -> bool:
        """An enabled rule may hold what no policy requires. A run from before the read keeps the answer it had."""
        return self.state not in CLEAR_STATES and self.state != STATE_NOT_COLLECTED

    @property
    def withholds_clear(self) -> bool:
        """An enabled rule may apply to accounts that every policy leaves out."""
        return self.state not in CLEAR_STATES

    @property
    def reason(self) -> str:
        return plans_reason(self.state)

    @property
    def sentence(self) -> str:
        return policy_plans_sentence(self.state)

    def view(self) -> dict[str, Any]:
        """The block a verdict record carries. It counts and names plans only where a plan list was read."""
        result: dict[str, Any] = {"state": self.state}
        if self.plan_count:
            result.update(plan_count=self.plan_count, enabled_rule_count=self.enabled_rule_count)
        if self.affected_plans:
            result["affected_plans"] = [
                {"id": plan_id, **({"display_name": name} if name else {}), "enabled_rule_count": enabled}
                for plan_id, name, enabled in self.affected_plans[:_NAMED_PLANS_LIMIT]
            ]
        if self.error_class:
            result["error_class"] = self.error_class
        return result


def plans_reason(state: Any) -> str:
    """The reason code of a state. A state this version does not know is one it could not read."""
    return f"policy_plans_{state if isinstance(state, str) and state in STATES else STATE_NOT_READ}"


def policy_plans_sentence(state: Any) -> str:
    """What a state that withholds an answer means, for a reader."""
    return _SENTENCES.get(state if isinstance(state, str) else "", _SENTENCES[STATE_NOT_READ])


def clear_reason(view: Any) -> str | None:
    """Why a verdict record's ``policy_plans`` block cannot support a clear break-glass check, or ``None``."""
    state = view.get("state") if isinstance(view, Mapping) else STATE_NOT_COLLECTED
    return None if isinstance(state, str) and state in CLEAR_STATES else plans_reason(state)


def plans_not_offered(row: Mapping[str, Any]) -> bool:
    """Whether the coverage row of the plan list holds Graph's answer for a segment it does not serve to the tenant."""
    error = row.get("error")
    return bool(
        row.get("status") == "failed" and row.get("error_class") in _NOT_SERVED_CLASSES
        and isinstance(error, str) and _SEGMENT_NOT_SERVED.fullmatch(error.strip())
    )


def _failure(section: Mapping[str, Any]) -> str | None:
    """The error class of a section or row whose read failed. A cut list in the normaliser's view is not a failed one."""
    if not (section.get("error") or section.get("error_class")):
        return None
    error_class = str(section.get("error_class") or "unknown")
    return None if error_class == _INCOMPLETE and section_was_cut(section) else error_class


def _cut(section: Mapping[str, Any]) -> bool:
    return section_was_cut(section) or bool(section.get("bounded_sample")) or bool(section.get("@odata.nextLink"))


def _rows(section: Any) -> list[Any] | None:
    value = section.get("value") if isinstance(section, Mapping) else None
    return value if isinstance(value, list) else None


class _Doubts:
    """Why one read does not prove that no rule is enabled."""

    def __init__(self) -> None:
        self.states: set[str] = set()
        self.error_class: str | None = None

    def add(self, state: str, error_class: str | None = None) -> None:
        self.states.add(state)
        self.error_class = self.error_class or error_class

    def read(self, section: Mapping[str, Any]) -> None:
        """A failed or cut read, whatever rows it kept."""
        failure = _failure(section)
        if failure:
            self.add(STATE_NOT_READ, failure)
        elif _cut(section):
            self.add(STATE_TRUNCATED)


def _plan_names(plans: list[Any], doubts: _Doubts) -> dict[str, str | None]:
    names: dict[str, str | None] = {}
    for plan in plans:
        plan_id = plan.get("id") if isinstance(plan, Mapping) else None
        if not isinstance(plan_id, str) or not plan_id:
            doubts.add(STATE_NOT_READ)
            continue
        name = plan.get("displayName")
        names[plan_id] = name if isinstance(name, str) and name else None
    return names


def _enabled_rules(reads: list[Mapping[str, Any]], doubts: _Doubts) -> int:
    """How many rules of one plan are enabled. A rule whose state is missing or unknown is a doubt, never a disabled one."""
    enabled = 0
    for read in reads:
        doubts.read(read)
        rules = read.get("rules")
        if not isinstance(rules, list):
            doubts.add(STATE_NOT_READ)
            continue
        for rule in rules:
            state = rule.get("state") if isinstance(rule, Mapping) else None
            if state == _RULE_ENABLED:
                enabled += 1
            elif not (isinstance(state, str) and state in _RULE_NOT_ENFORCED):
                doubts.add(STATE_RULE_STATE_UNKNOWN)
    return enabled


def read_policy_plans(payload: Any) -> PolicyPlans:
    """The reading of a ``conditional_access`` payload. Everything it cannot show to be no enabled rule withholds."""
    if not isinstance(payload, Mapping) or not {PLANS, PLAN_RULES} & payload.keys():
        return PolicyPlans()
    listed, rules_section = payload.get(PLANS), payload.get(PLAN_RULES)
    plans = _rows(listed)
    if (isinstance(listed, Mapping) and listed.get("reason") == NOT_OFFERED_REASON and plans == []
            and not _failure(listed) and not _cut(listed)):
        return PolicyPlans(STATE_NOT_OFFERED)

    doubts = _Doubts()
    if isinstance(listed, Mapping):
        doubts.read(listed)
    if plans is None and not doubts.states:
        doubts.add(STATE_NOT_READ)
    names = _plan_names(plans or [], doubts)
    # Why a plan has no rules row: the reads stopped at a limit, or they failed.
    unread = _Doubts()
    if isinstance(rules_section, Mapping):
        unread.read(rules_section)
        doubts.read(rules_section)
    if not unread.states:
        unread.add(STATE_NOT_READ)
    reads: dict[str, list[Mapping[str, Any]]] = {}
    for row in _rows(rules_section) or []:
        if isinstance(row, Mapping) and isinstance(row.get("planId"), str):
            reads.setdefault(row["planId"], []).append(row)
            # Rules that were read for a plan the list no longer names (a cut or failed list) still count.
            names.setdefault(row["planId"], None)
        else:
            doubts.add(STATE_NOT_READ)
    enabled_rules: dict[str, int] = {}
    doubtful: list[str] = []
    for plan_id in names:
        own = _Doubts() if plan_id in reads else unread
        enabled = _enabled_rules(reads.get(plan_id, []), own)
        if enabled:
            enabled_rules[plan_id] = enabled
        if own.states:
            doubtful.append(plan_id)
        for state in own.states:
            doubts.add(state, own.error_class)

    state = STATE_ENABLED_RULE if enabled_rules else next(
        (item for item in (STATE_NOT_READ, STATE_TRUNCATED, STATE_RULE_STATE_UNKNOWN) if item in doubts.states), STATE_NO_ENABLED_RULE)
    return PolicyPlans(
        state=state,
        plan_count=len(names),
        enabled_rule_count=sum(enabled_rules.values()),
        affected_plans=tuple((plan_id, names[plan_id], enabled_rules.get(plan_id, 0)) for plan_id in enabled_rules or doubtful),
        error_class=doubts.error_class if state == STATE_NOT_READ else None,
    )


# ---- what a run withheld ------------------------------------------------------------------------------------------

# The rules a withheld main verdict leaves open: control -> (the rule the policies alone would raise, the narrower rules
# that rest on the same verdict). The severities are those the finding would have had (``findings.py``).
_MAIN_RULES: Mapping[str, tuple[str, tuple[str, ...]]] = {
    "cis_v8_mfa_strength": ("ca.cis_v8_mfa_strength_not_enforced", ()),
    "cis_v8_phishing_resistant_mfa": ("ca.cis_v8_phishing_resistant_mfa_not_enforced", ()),
    "effective_mfa": ("ca.mfa_not_enforced", ("ca.mfa_split_across_policies",)),
    "administrator_mfa": (
        "ca.admin_mfa_not_enforced",
        ("ca.admin_phishing_resistant_mfa_not_enforced", "ca.admin_mfa_role_set_incomplete"),
    ),
    "legacy_authentication_block": ("ca.legacy_auth_not_blocked", ()),
}
_EXCLUSION_VERDICTS = frozenset({"enforced_with_exclusions", "blocked_with_exclusions"})
_NARROWER_RULES: Mapping[str, tuple[str, str]] = {
    "single_policy_verdict": ("ca.mfa_split_across_policies", "low"),
    "phishing_resistant_verdict": ("ca.admin_phishing_resistant_mfa_not_enforced", "low"),
    "phishing_resistant_role_catalog_verdict": ("ca.admin_phishing_resistant_mfa_not_enforced", "low"),
    "role_catalog_verdict": ("ca.admin_mfa_role_set_incomplete", "medium"),
}
_RISK_SIGNAL, _RISK_RULE, _RISK_SEVERITY = "risk_based_conditional_access", "detection.no_risk_based_policies", "medium"
_SEVERITY_ORDER = ("low", "medium", "high", "critical")
_REASON_PREFIX = "policy_plans_"


@dataclass(frozen=True)
class Withheld:
    """A rule that a run could not raise because of the plans.

    ``severity`` is that of the finding the policies alone would have raised, or ``None`` for a narrower rule that the
    withheld main verdict leaves open and that the policies give no finding of its own.
    """

    rule_id: str
    severity: str | None
    state: str


def _records_of(sections: Mapping[str, Any], name: str) -> list[Mapping[str, Any]]:
    section = sections.get(name)
    rows = section.get("records") if isinstance(section, Mapping) else None
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


def withheld_rules(sections: Mapping[str, Any]) -> list[Withheld]:
    """The rules that the policies alone would have raised, or could not judge, in the run of these normalised sections.

    The gates read it so that a withheld answer is never a passed one, and the comparisons so that a finding which the
    baseline withheld is not called a new one. A run from before the plans were read withheld nothing.
    """
    found: list[Withheld] = []
    for record in _records_of(sections, "identity_control_verdicts"):
        control = str(record.get("control"))
        view = record.get("policy_plans")
        state = str(view.get("state")) if isinstance(view, Mapping) else STATE_NOT_READ
        policies_only = record.get("policies_only_verdict")
        if policies_only and control in _MAIN_RULES:
            rule_id, narrower = _MAIN_RULES[control]
            # Separate policies that each block one legacy client type are a medium finding, as exclusions are.
            partial = policies_only in _EXCLUSION_VERDICTS or bool(record.get("block_split_across_policies"))
            found.append(Withheld(rule_id, "medium" if partial else "high", state))
            # The narrower administrator findings are raised beside a verdict with exclusions, not beside a missing control.
            readings = record.get("policies_only_readings")
            severities: dict[str, str] = {}
            if control == "administrator_mfa" and policies_only == "enforced_with_exclusions" and isinstance(readings, Mapping):
                severities = dict(_NARROWER_RULES[name] for name in readings if name in _NARROWER_RULES)
            found.extend(Withheld(name, severities.get(name), state) for name in narrower)
            continue
        reasons = record.get("undecided_reasons")
        for name, causes in (reasons.items() if isinstance(reasons, Mapping) else ()):
            if name in _NARROWER_RULES and causes and all(str(cause).startswith(_REASON_PREFIX) for cause in causes):
                found.append(Withheld(*_NARROWER_RULES[name], state))
    for record in _records_of(sections, "detection_signal_objects"):
        reason = str(record.get("reason") or "")
        if record.get("name") == _RISK_SIGNAL and reason.startswith(_REASON_PREFIX):
            found.append(Withheld(_RISK_RULE, _RISK_SEVERITY, reason.removeprefix(_REASON_PREFIX)))
    return found


def severity_rank(severity: Any) -> int:
    text = str(severity or "medium").lower()
    return _SEVERITY_ORDER.index(text) + 1 if text in _SEVERITY_ORDER else 0


def hidden_by_plans(sections: Mapping[str, Any], finding: Mapping[str, Any]) -> str | None:
    """Why the run of ``sections`` could not have raised ``finding``, which a later run holds, or ``None``.

    Only a plan read that did not settle the question hides it. A run that read an enabled rule, followed by one where the
    finding is raised (so no rule is enabled any more), shows a change in the tenant. A finding that is more severe than
    what the policies showed then is a change too, and the emergency-access check is raised whatever the plans hold.
    """
    rule_id = str(finding.get("rule_id") or "")
    for item in withheld_rules(sections):
        if item.rule_id == rule_id and item.state != STATE_ENABLED_RULE:
            if item.severity is None or severity_rank(finding.get("severity")) <= severity_rank(item.severity):
                return plans_reason(item.state)
    return None


# A run whose reading is not known, and the default of the verdicts that take one.
PLANS_NOT_COLLECTED = PolicyPlans()
