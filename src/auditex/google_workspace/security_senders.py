"""Reduce Gmail filter sender criteria to a security-sender boolean before writing evidence."""
from __future__ import annotations

import re
from typing import Any

from azure_tenant_audit.collection_gaps import section_was_cut
from azure_tenant_audit.data_minimisation import (
    GMAIL_FILTER_TEXT_FIELDS,
    rule_sender_address,
    security_sender_addresses,
    strip_text_fields,
)
from azure_tenant_audit.exposure_lookup import is_safe_domain_name

from .drive_scope import tenant_domain_names

SIGNAL = "gws.filter_trashes_security_sender"
FROM_SECURITY_SENDER = "from_security_sender"

# https://developers.google.com/workspace/gmail/api/guides/filter_settings
def gmail_filter_suppresses(action: Any) -> bool | None:
    if not isinstance(action, dict) or not action:
        return None
    add, remove = action.get("addLabelIds", []), action.get("removeLabelIds", [])
    if not all(isinstance(labels, list) and all(isinstance(label, str) and label for label in labels)
               for labels in (add, remove)):
        return None
    if set(add) & set(remove):
        return None
    # Removing INBOX is the documented archive action, with or without removing UNREAD to mark the mail read.
    return "TRASH" in add or "INBOX" in remove


def filter_domains(directory: Any, workspace_domain: str | None) -> tuple[set[str], bool]:
    section = directory.get("domains") if isinstance(directory, dict) else None
    names = None
    if isinstance(section, dict) and not (
        section_was_cut(section) or section.get("error") or section.get("error_class") or section.get("status") == "partial"
    ):
        names = tenant_domain_names(section.get("value"))
    domains = set(names or ())
    if is_safe_domain_name(workspace_domain):
        domains.add(workspace_domain.lower())
    return domains, names is not None


# https://support.google.com/mail/answer/7190
_FROM_OPERATOR = re.compile(r'^(-?)from:(.+)$', re.IGNORECASE)
_QUERY_TOKEN = re.compile(r'(?:[^\s"{}()]+|"[^"]*")+|[{}()]')


def _query_senders(query: Any) -> tuple[set[str] | None, set[str]] | None:
    """Exact sender constraints. A complex sender expression stays unknown."""
    if not isinstance(query, str) or not query.strip() or query.count('"') % 2:
        return None
    tokens = _QUERY_TOKEN.findall(query)
    from_terms = [(token, match) for token in tokens if (match := _FROM_OPERATOR.fullmatch(token))]
    if not from_terms:
        # A truncated or grouped sender operator is not an empty constraint.
        return None if any(token.lower().lstrip("-").startswith("from:") for token in tokens) else (None, set())
    addresses = [(match[1], rule_sender_address(match[2].removeprefix('"').removesuffix('"'))) for _, match in from_terms]
    if any(address is None for _, address in addresses):
        return None
    positives = {address for sign, address in addresses if not sign}
    negatives = {address for sign, address in addresses if sign}
    grouped = tokens[0] == "{" and tokens[-1] == "}" and len(tokens) == len(from_terms) + 2
    alternates = len(tokens) == len(from_terms) * 2 - 1 and all(
        token.upper() == "OR" if index % 2 else _FROM_OPERATOR.fullmatch(token)
        for index, token in enumerate(tokens)
    )
    if not negatives and (grouped or alternates):
        return positives, set()
    if any(token in "{}()" or token.upper() == "OR" for token in tokens):
        return None
    return (set() if len(positives) > 1 else positives or None), negatives


def _from_security_sender(
    criteria: Any, domains: set[str], complete: bool, *, query_read: bool,
) -> bool | None:
    if not isinstance(criteria, dict):
        return None
    sender = rule_sender_address(criteria.get("from"))
    if "from" in criteria and sender is None:
        return None
    included, excluded = ({sender} if sender else None), set()
    if "query" in criteria:
        parsed = _query_senders(criteria["query"])
        if parsed is None:
            return None
        positive, excluded = parsed
        if positive is not None:
            included = positive if included is None else included & positive
    elif not sender and not query_read:
        return None  # this older read may have discarded its entire Gmail query
    if "negatedQuery" in criteria:
        parsed = _query_senders(criteria["negatedQuery"])
        if parsed != (None, set()):
            return None  # the legacy sample contains an exclusion whose sender effect is unproven
    if included is None or not (included - excluded):
        return False
    matching = (included - excluded) & security_sender_addresses(SIGNAL, domains)
    return True if matching else (False if complete else None)


def minimise_gmail_filter_senders(
    mailbox: dict[str, Any], domains: set[str], complete: bool, *, query_read: bool = False,
) -> dict[str, Any]:
    filters = mailbox.get("filters")
    if not isinstance(filters, list):
        return mailbox
    rows = []
    for item in filters:
        if not isinstance(item, dict):
            rows.append(item)
            continue
        row = dict(item)
        criteria = row.get("criteria")
        if FROM_SECURITY_SENDER not in row and gmail_filter_suppresses(row.get("action")) is not False:
            row[FROM_SECURITY_SENDER] = _from_security_sender(criteria, domains, complete, query_read=query_read)
        if isinstance(criteria, dict):
            row["criteria"] = strip_text_fields(criteria, GMAIL_FILTER_TEXT_FIELDS, keep_presence=False)
        elif "criteria" in row:
            row["criteria"] = None
        rows.append(row)
    return {**mailbox, "filters": rows}
