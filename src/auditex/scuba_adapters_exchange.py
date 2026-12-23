"""Read-only Exchange projections for the in-memory deterministic rule view."""
from __future__ import annotations

from typing import Any

from auditex.scuba_projection import (
    Bundle,
    Unavailable,
    _boolean,
    _fields,
    _nullable_text,
    _strings,
    _text,
)


def _exchange_rows(bundle: Bundle, operation: str, *, keep_malformed: bool = False) -> list[Any]:
    """Read health-checked rows for EXO 1.1, 6.1, 6.2 and 7.1 without projecting message content."""
    return bundle.operation('exchange_policy', operation, keep_malformed=keep_malformed)


def remote_domains(bundle: Bundle) -> list[dict[str, Any]]:
    """Project the domain and forwarding flag read by MS.EXO.1.1 without names or other remote-domain settings."""
    # A row that is not an object (null, a string, a number, a list) is kept as a sibling to mark unusable, never a
    # reason to withhold the rows beside it (M365-REPLAY-REPAIR2).
    rows = _exchange_rows(bundle, 'remoteDomains', keep_malformed=True)
    if not rows:
        # An empty list proves nothing about forwarding: the section is withheld. The kind is one the assessment
        # schema names, so the diagnostic validates (M365-REPLAY-DEFECTS 3).
        raise Unavailable(field='$', kind='unseen_shape')
    result = []
    unusable: Unavailable | None = None
    for row in rows:
        try:
            item = _fields(row, {'DomainName': _text, 'AutoForwardEnabled': _boolean})
            bundle.known_fields(row, {'Name', 'DomainName', 'TrustedMailOutboundEnabled', 'AutoReplyEnabled',
                                      'AutoForwardEnabled', 'source_name', 'key', 'kind'})
        except Unavailable as exc:
            # A malformed row (an object without the fields, or not an object at all) must not hide a confirmed
            # violation on a sibling (M365-REPLAY-REPAIR, M365-REPLAY-REPAIR2): it is passed on as an empty object,
            # which the rule reads as unusable, so a labelled forwarding domain still reads not met and otherwise the
            # policy reads not assessed. The marker fails the model's shape gate, so the model view is withheld with
            # the diagnostic while the rule view keeps the valid rows (``rule_view: adapter``).
            unusable = unusable or exc
            result.append({})
            continue
        item['DomainName'] = item['DomainName'].lower()
        result.append(item)
    if unusable is not None and not any(result):
        raise unusable
    return result


def transport_rule(bundle: Bundle) -> list[dict[str, Any]]:
    """Project the fields read by MS.EXO.7.1 without rule names, priorities, recipients or disclaimer text.

    The two counts say whether the rule covers all mail from outside; null when this run did not read them.
    """
    result = []
    for row in _exchange_rows(bundle, 'transportRules'):
        item = _fields(row, {'State': _text, 'Mode': _text,
                             'FromScope': _nullable_text, 'PrependSubject': _nullable_text})
        for key in ('ConditionCount', 'ExceptionCount'):
            item[key] = row.get(key)
        allowed = {'ConditionCount', 'ExceptionCount', 'Name', 'State', 'Priority', 'Mode', 'RedirectMessageTo', 'BlindCopyTo', 'CopyTo',
                   'AddToRecipients', 'FromScope', 'PrependSubject', 'source_name', 'key', 'kind'}
        bundle.known_fields(row, allowed)
        # Record deliberately dropped collector fields by their fixed names, never their values.
        bundle.ignored_fields.update(row.keys() & (allowed - item.keys()))
        result.append(item)
    return result


def sharing_policy(bundle: Bundle) -> list[dict[str, Any]]:
    """Project the name and string domains read by MS.EXO.6.1 and 6.2 without other sharing-policy settings."""
    result = []
    for row in _exchange_rows(bundle, 'sharingPolicy'):
        item = _fields(row, {'Name': _text, 'Domains': _strings})
        bundle.known_fields(row, {'Name', 'Domains', 'source_name', 'key', 'kind'})
        result.append(item)
    return result


ADAPTERS = {'remote_domains': remote_domains, 'transport_rule': transport_rule,
            'sharing_policy': sharing_policy}
