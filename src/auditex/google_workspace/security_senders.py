"""Reduce Gmail filter sender criteria to a security-sender boolean before writing evidence."""
from __future__ import annotations

import re
from itertools import pairwise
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
_FROM_OPERATOR = re.compile(r'^(-?)from:(.*)$', re.IGNORECASE)
_SEARCH_TOKEN = re.compile(r'(?:[^\s"{}()|\\]+|"[^"\\]*")+|[{}()|]')
_SENDER_FRAGMENT = re.compile(r"[\w.+%@'-]+(?: [\w.+%@'-]+)*")
_QUOTED_DISPLAY_ADDRESS = re.compile(r'"[^"]*"\s*(<[^<>]+>)')
_GROUP_END = {"{": "}", "(": ")"}
_ALTERNATIVE = frozenset({"OR", "|"})
_NON_SENDER_OPERATORS = frozenset({
    "to", "cc", "bcc", "subject", "after", "before", "older", "newer", "older_than", "newer_than",
    "label", "category", "has", "list", "filename", "in", "is", "deliveredto", "size", "larger",
    "smaller", "rfc822msgid", "header",
})


def _search_tokens(value: Any) -> list[str]:
    if not isinstance(value, str) or value.count('"') % 2 or "\\" in value:
        return []
    return _SEARCH_TOKEN.findall(value)


def _sender_constraint(value: str) -> str | None:
    value = value.strip()
    if display_address := _QUOTED_DISPLAY_ADDRESS.fullmatch(value):
        value = display_address[1]
    elif value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if value.startswith(("-", "+")) or any(char in value for char in ':{}()|"') or any(
        word.upper() in {"AND", "AROUND", "NOT", "OR"} or word.startswith(("-", "+"))
        for word in value.split()
    ):
        return None
    address = rule_sender_address(value)
    if address is not None:
        return address
    text = value.lower()
    if len(text) <= 254 and text.count("@") <= 1 and _SENDER_FRAGMENT.fullmatch(text) and any(
        char.isalnum() for char in text
    ):
        return text
    return None


def _sender_options(
    tokens: list[str], *, query_terms: bool = False, allow_phrase: bool = False,
) -> set[str] | None:
    """Read one sender or a union of senders. Braces also separate alternatives by whitespace."""
    if not tokens:
        return None
    opener = tokens[0]
    if opener in _GROUP_END:
        if tokens[-1] != _GROUP_END[opener]:
            return None
        tokens = tokens[1:-1]
        allow_phrase = False

    separators = [index for index, token in enumerate(tokens) if token.upper() in _ALTERNATIVE]
    if opener == "{":
        if any(index == 0 or index == len(tokens) - 1 or tokens[index - 1].upper() in _ALTERNATIVE
               for index in separators):
            return None
        parts = [[token] for token in tokens if token.upper() not in _ALTERNATIVE]
    else:
        boundaries = [-1, *separators, len(tokens)]
        parts = [tokens[left + 1:right] for left, right in pairwise(boundaries)]

    options = set()
    for part in parts:
        if not part or (len(part) != 1 and not allow_phrase):
            return None
        value = " ".join(part)
        if query_terms and (match := _FROM_OPERATOR.fullmatch(value)):
            if match[1]:
                return None
            value = match[2]
        constraint = _sender_constraint(value)
        if constraint is None:
            return None
        options.add(constraint)
    return options or None


def _matches_sender(candidate: str, constraint: str) -> bool:
    # Gmail's "me" is a mailbox alias, not a fragment of another account's address.
    if constraint == "me":
        return False
    if rule_sender_address(constraint) is not None:
        return candidate == constraint
    return constraint in candidate


def _query_senders(query: Any) -> tuple[list[set[str]], set[str]] | None:
    """Each positive group is required, with alternatives within a group. Unreadable syntax stays unknown."""
    tokens = _search_tokens(query)
    if not tokens:
        return None

    first_term = tokens[1] if tokens[0] in _GROUP_END and len(tokens) > 1 else tokens[0]
    if first_term.lower().startswith("from:"):
        options = _sender_options(tokens, query_terms=True)
        if options is not None:
            return [options], set()

    positives: list[set[str]] = []
    negatives: set[str] = set()
    expect_term = True
    has_alternatives = False
    terms = iter(tokens)
    for token in terms:
        if token.upper() in _ALTERNATIVE | {"AND"}:
            if expect_term:
                return None
            expect_term = True
            has_alternatives |= token.upper() in _ALTERNATIVE
            continue
        expect_term = False
        operator, colon, value = token.lstrip("-").partition(":")
        # A quoted query phrase may contain a colon without being a search operator.
        if token.removeprefix("-").startswith('"') and token.endswith('"'):
            continue
        if token.startswith("--") or (colon and operator.lower() not in _NON_SENDER_OPERATORS | {"from"}):
            return None
        if colon and not value:
            opener = next(terms, "")
            if opener not in _GROUP_END:
                return None
            group = [opener]
            for part in terms:
                group.append(part)
                if part == _GROUP_END[opener]:
                    break
            if group[-1] != _GROUP_END[opener] or len(group) < 3 or any(part in "{}()" for part in group[1:-1]):
                return None
            # A term inside another operator's group can affect sender matching.
            if operator.lower() != "from" and any(":" in part for part in group[1:-1]):
                return None
        else:
            group = [value]

        if match := _FROM_OPERATOR.fullmatch(token):
            options = _sender_options(group)
            if options is None:
                return None
            if match[1]:
                negatives.update(options)
            else:
                positives.append(options)
        elif token in "{}()" or token.upper() in {"NOT", "AROUND"}:
            return None
    if expect_term or (has_alternatives and (positives or negatives)):
        return None
    return positives, negatives


def _from_security_sender(
    criteria: Any, domains: set[str], complete: bool, *, query_read: bool,
) -> bool | None:
    if not isinstance(criteria, dict):
        return None
    included: list[set[str]] = []
    excluded: set[str] = set()
    if "from" in criteria:
        senders = _sender_options(_search_tokens(criteria["from"]), allow_phrase=True)
        if senders is None:
            return None
        included.append(senders)
    if "query" in criteria:
        parsed = _query_senders(criteria["query"])
        if parsed is None:
            return None
        positive, excluded = parsed
        included.extend(positive)
    elif not included and not query_read:
        return None  # this older read may have discarded its entire Gmail query
    if "negatedQuery" in criteria:
        parsed = _query_senders(criteria["negatedQuery"])
        if parsed != ([], set()):
            return None  # the legacy sample contains an exclusion whose sender effect is unproven
    if not included or any(not (group - excluded - {"me"}) for group in included):
        return False
    matching = any(
        all(any(_matches_sender(candidate, constraint) for constraint in group) for group in included)
        and not any(_matches_sender(candidate, constraint) for constraint in excluded)
        for candidate in security_sender_addresses(SIGNAL, domains)
    )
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
            kept = strip_text_fields(criteria, GMAIL_FILTER_TEXT_FIELDS, keep_presence=False)
            # Preserve the existing address evidence and discard free-form sender fragments.
            sender = kept.get("from")
            if not isinstance(sender, str) or _sender_constraint(sender) is None or rule_sender_address(sender) is None:
                kept.pop("from", None)
            row["criteria"] = kept
        elif "criteria" in row:
            row["criteria"] = None
        rows.append(row)
    return {**mailbox, "filters": rows}
