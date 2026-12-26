"""``manual_only``: the 14 policies that ScubaGoggles v1.1.0 leaves to a manual check (design section 1).

ScubaGoggles reports them as "Currently not able to be tested automatically" (SG:scubagoggles/rego/Utils.rego:562).
For some of them Google's Policy API may return a setting; Auditex has no rule for it. Three policies that
ScubaGoggles leaves to a manual check (GEMINI.3.1, 3.2 and 4.1) do have a ``setting`` rule here (issue 304), and
their saved manual answers stay readable (``released_manual_row``).
The kind is evidence-free: it always answers not_assessed with the fixed reason, on any evidence.
"""
from __future__ import annotations

from ..record import _A
from .catalogue import row_for

MANUAL_CHECK = "data_unavailable_manual_check"
_TEXT = ("Data unavailable: ScubaGoggles v1.1.0 marks this policy for a manual check and Auditex has no rule for it; "
         "check it by hand in the Admin console against the baseline text.")


def manual_only(policy_id: str, row: dict, sections: dict) -> dict:
    return _A(policy_id, MANUAL_CHECK, _TEXT, "manual_check", ["gws_tenant"])


_RULED_SINCE = ("GWS.GEMINI.3.1v1", "GWS.GEMINI.3.2v1", "GWS.GEMINI.4.1v1")


def released_manual_row(policy_id: str, rule_id: str) -> dict | None:
    """The row a saved ``manual_only`` answer was written from, for a policy that has a rule now; else None. Only
    ``validate_assessment`` reads it: ``assess`` never gives this answer for these policies again."""
    if policy_id not in _RULED_SINCE or rule_id != f"{policy_id}.manual_only":
        return None
    return {**row_for("GWS.MEET.6.3v1"), "rule_id": rule_id}


KINDS = {"manual_only": manual_only}
