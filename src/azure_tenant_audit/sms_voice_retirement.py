"""What depends on Microsoft's own SMS and voice delivery for MFA, which Microsoft retires.

Microsoft-provided SMS and voice authentication retires from 1 February 2027, and from 1 July 2027 for Global
Administrators and external users; internal guests follow the February date (Microsoft Learn: ``concept-sms-voice-retirement``
and ``concept-sms-voice-retirement-experience``). From then on:

* a Conditional Access policy that only SMS or voice can satisfy blocks the users it covers. ``policy_requirement`` reads
  that from the policy's authentication strength;
* a user whose only MFA methods are phone methods can no longer complete MFA with them. ``registration_fields`` reads that
  from the method types of the registration report.

A telephony provider of the customer's own keeps SMS and voice working. No read of Auditex shows whether one is configured, so
both answers are information about a later change: they alter no verdict on MFA.

Each answer is ``yes``, ``no`` or ``not_determined`` with a ``reason``. An answer that was refused, cut, malformed or holds a
name this module does not know is never read as ``no``. Nothing here performs I/O.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .identity_controls import (
    _BUILT_IN_MFA_STRENGTH_IDS,
    _MULTI_FACTOR_MODES,
    _SINGLE_FACTOR_MODES,
    _populated,
    policy_targeting,
)

RETIREMENT_DATE = "2027-02-01"
LATER_RETIREMENT_DATE = "2027-07-01"  # Global Administrators and external users

YES = "yes"
NO = "no"
NOT_DETERMINED = "not_determined"

_RETIRED_MODES = frozenset({"sms", "voice"})
_NOT_ENFORCED_STATES = frozenset({"disabled", "enabledforreportingbutnotenforced"})
_KNOWN_MODES = _SINGLE_FACTOR_MODES | _MULTI_FACTOR_MODES | {"microsoftauthenticatorpush"}

# ``methodsRegistered`` of the registration report, lower-case. Microsoft Graph documents the names by example only
# (mobilePhone, email, passKeyDeviceBound), so a name on none of these lists is not classified and settles nothing. A
# Temporary Access Pass is left out on purpose: it is an MFA method, but one that expires. They are values, never mapping
# keys, so each list is one string and stays out of the field names that the redaction never renames.
_PHONE_METHODS = frozenset("mobilephone alternatemobilephone officephone".split())
_RESET_ONLY_METHODS = frozenset("email securityquestion".split())
_OTHER_MFA_METHODS = frozenset(
    """
    microsoftauthenticatorpush microsoftauthenticatorpasswordless softwareonetimepasscode hardwareonetimepasscode
    windowshelloforbusiness macossecureenclavekey fido2 fido2securitykey passkeydevicebound
    passkeydeviceboundauthenticator passkeydeviceboundwindowshello passkeysynced
    """.split()
)
_CLASSIFIED_METHODS = _PHONE_METHODS | _RESET_ONLY_METHODS | _OTHER_MFA_METHODS


def _texts(value: Any) -> list[str] | None:
    """The entries of a list of names, or ``None`` for anything else. A bare string is no list: ``password,sms`` is one
    combination, and split at the comma it would read as a password on its own."""
    if isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value):
        return list(value)
    return None


def _allowed_combinations(
    strength: Mapping[str, Any], strengths: Iterable[Mapping[str, Any]]
) -> tuple[list[str], str | None]:
    """The combinations a strength allows, from the policy itself or from the strength list, or why they are not known."""
    if own := _texts(strength.get("allowedCombinations")):
        return own, None
    strength_id = str(strength.get("id") or "").lower()
    if not strength_id:
        return [], "authentication_strength_not_readable"
    listed = [_texts(row.get("allowedCombinations")) for row in strengths if str(row.get("id") or "").lower() == strength_id]
    if not listed:
        return [], "authentication_strength_not_found"
    if len({tuple(sorted(item or ())) for item in listed}) > 1:
        return [], "authentication_strength_conflict"
    return (listed[0], None) if listed[0] else ([], "allowed_combinations_not_returned")


def _combinations_state(combinations: Iterable[str]) -> tuple[str, str | None]:
    state, reason = YES, None
    for combination in combinations:
        modes = {mode.strip().lower() for mode in combination.split(",") if mode.strip()}
        if modes & _RETIRED_MODES:
            continue
        if modes and modes <= _KNOWN_MODES:
            return NO, None
        state, reason = NOT_DETERMINED, "authentication_method_not_recognised"
    return state, reason


def policy_requirement(policy: Mapping[str, Any], strengths: Iterable[Mapping[str, Any]]) -> dict[str, Any] | None:
    """Whether only SMS or voice can satisfy an enabled policy, or ``None`` for a policy that asks for no strength.

    The strength has to be the only way in: the policy asks for nothing else, or for all of its controls. A policy that
    is off or in report-only mode blocks nobody.
    """
    enforcement = str(policy.get("state") or "").lower()
    if enforcement in _NOT_ENFORCED_STATES:
        return None
    controls = policy.get("grantControls")
    # Controls in a shape that cannot be read may hold a strength: they are kept, and read as not determined below.
    strength = controls.get("authenticationStrength") if isinstance(controls, Mapping) else controls
    grant = policy_targeting(policy)["grant"]
    if not _populated(strength) or "block" in grant["built_in_controls"]:
        return None
    result: dict[str, Any] = {}
    combinations: list[str] = []
    if not isinstance(strength, Mapping):
        state, reason = NOT_DETERMINED, "authentication_strength_not_readable"
    else:
        result["authentication_strength"] = {
            key: str(strength[name]) for key, name in (("id", "id"), ("display_name", "displayName")) if strength.get(name)
        }
        combinations, reason = _allowed_combinations(strength, strengths)
        if combinations:
            state, reason = _combinations_state(combinations)
        elif str(strength.get("id") or "").lower() in _BUILT_IN_MFA_STRENGTH_IDS:
            # Microsoft's own strengths cannot be edited, and each accepts methods other than SMS and voice.
            state, reason = NO, None
        else:
            state = NOT_DETERMINED
    others = grant["built_in_controls"] or grant["terms_of_use"] or grant["custom_authentication_factors"]
    operator = str(grant["operator"] or "").upper()
    if others and operator == "OR":
        state, reason = NO, None
    elif others and operator != "AND" and state == YES:
        state, reason = NOT_DETERMINED, "grant_operator_not_read"
    if state != NO and enforcement != "enabled":
        state, reason = NOT_DETERMINED, "policy_state_not_read"
    return {
        "state": state,
        **({"reason": reason} if reason else {}),
        **result,
        **({"allowed_combinations": combinations} if combinations else {}),
    }


def unclassified_methods(methods: Iterable[str]) -> list[str]:
    return [name for name in methods if name.lower() not in _CLASSIFIED_METHODS]


def _phone_only(registered: Any, methods: list[str] | None) -> tuple[str, str | None]:
    names = {name.lower() for name in methods or []}
    if registered is False:
        # No MFA method to lose. The registration rules report the account. A phone method beside it says otherwise.
        contradiction = names & _PHONE_METHODS and not names & _OTHER_MFA_METHODS
        return (NOT_DETERMINED, "registration_contradicts_itself") if contradiction else (NO, None)
    if methods is None:
        return NOT_DETERMINED, "method_names_not_returned"
    if names & _OTHER_MFA_METHODS:
        return NO, None
    if unclassified_methods(methods):
        return NOT_DETERMINED, "method_not_classified"
    if registered is not True:
        return NOT_DETERMINED, "mfa_registration_not_returned"
    return (YES, None) if names & _PHONE_METHODS else (NOT_DETERMINED, "no_mfa_method_listed")


def registration_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    """The method type names of a registration report row, and whether its only MFA methods are phone methods.

    Methods for password reset alone are left out of the answer. The report gives type names: no phone number, address or
    key of a method is read.
    """
    methods = _texts(row.get("methodsRegistered"))
    state, reason = _phone_only(row.get("isMfaRegistered"), methods)
    return {"methods_registered": methods, "mfa_phone_only": state, "mfa_phone_only_reason": reason}
