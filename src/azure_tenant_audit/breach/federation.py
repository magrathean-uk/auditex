"""Breach sweep, federation configuration: the Golden SAML pattern on a federated domain.

Answered from ``domain_federation_configs`` (the ``domains_hybrid`` collector's read of
``GET /domains/{id}/federationConfiguration`` for each federated domain, with the optional
``Domain-InternalFederation.Read.All`` permission). ``breach.federation_config_suspicious`` (high) fires for a federated
domain whose configuration, read in full, shows either:

* an issuer that does not belong to the sign-in host: the registrable domain of the ``issuerUri`` host differs from that
  of the ``passiveSignInUri`` host (a forged-token issuer next to a genuine sign-in page). An issuer that is not an
  http(s) URL (a URN, as some IdPs use) has no host to compare and is not judged on this test;
* a second signing certificate that is not a rollover. Entra accepts tokens signed with ``nextSigningCertificate``, so an
  attacker who adds one can mint tokens for every user of the domain. A rollover, as AD FS automatic rollover and
  Okta/Ping key rotation do it, is: the same subject as the current certificate, a validity that starts no earlier and
  ends later than the current one, and a current certificate inside ``ROLLOVER_DAYS`` of expiry. Anything else (another
  subject, a parked certificate months before expiry, one that ends first) fires.

False positives: a planned IdP move (AD FS to Okta, say) or a manual early rollover. Waive the finding by domain: its id
is ``breach:federation:<domain>``. The rule reads configuration state, not events, so the window does not bound it.

Not assessed is never clear. :func:``coverage`` returns per-rule gaps (section absent, the read not assessed with its
reason such as ``scope_not_granted``, a malformed section, a truncated fan-out, or no domain judged) and partials (some
federated domains unread or malformed, named with their count).
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from . import register, register_coverage
from ._build import finding, parse_time, records

SECTION = "domain_federation_configs"
RULE_ID = "breach.federation_config_suspicious"
READ_KIND = "domain_federation_read"
DOMAIN_KIND = "domain_federation_configuration"
# AD FS generates the next certificate 20 days before expiry (CertificateGenerationThreshold) and promotes it 5 days
# later; Okta and Ping publish the next key weeks ahead. 45 days covers both with room.
ROLLOVER_DAYS = 45
# Two-letter country-code TLDs whose registrable domains sit one label deeper (contoso.co.uk).
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "ltd", "net", "org", "plc", "ne", "or", "go"})
MISMATCH = "issuer_host_mismatch"
SECOND_CERT = "second_signing_certificate"


def _base_domain(host: str) -> str:
    labels = [label for label in host.lower().rstrip(".").split(".") if label]
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _host(value: Any) -> str | None:
    """The host of an http(s) URL; ``""`` for a well-formed non-URL issuer (a URN); ``None`` for anything else."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    if parts.scheme.lower() in ("http", "https"):
        return parts.hostname or None
    return "" if parts.scheme and ":" in value else None


def _certificate(value: Any) -> tuple[str, str, datetime, datetime] | None:
    if not isinstance(value, dict):
        return None
    thumbprint, subject = value.get("thumbprint"), value.get("subject_hash")
    start, end = parse_time(value.get("not_before")), parse_time(value.get("not_after"))
    if not isinstance(thumbprint, str) or not thumbprint or not isinstance(subject, str) or not subject:
        return None
    if start is None or end is None or end <= start:
        return None
    return thumbprint.upper(), subject, start, end


def judge(record: dict[str, Any], now: datetime) -> list[str] | None:
    """The suspicious patterns of one domain's configuration (empty when none); ``None`` when it cannot be judged."""
    if record.get("status") != "ok":
        return None
    issuer, passive = _host(record.get("issuer_uri")), _host(record.get("passive_sign_in_uri"))
    current = _certificate(record.get("signing_certificate"))
    if issuer is None or not passive or current is None:
        return None
    reasons: list[str] = []
    if issuer and _base_domain(issuer) != _base_domain(passive):
        reasons.append(MISMATCH)
    raw_next = record.get("next_signing_certificate")
    if raw_next is not None:
        nxt = _certificate(raw_next)
        if nxt is None:
            return None
        if nxt[0] != current[0]:
            rollover = (
                nxt[1] == current[1]
                and nxt[2] >= current[2]
                and nxt[3] > current[3]
                and current[3] - now <= timedelta(days=ROLLOVER_DAYS)
            )
            if not rollover:
                reasons.append(SECOND_CERT)
    return reasons


def _read(snapshot: dict[str, Any]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    rows = records(snapshot, SECTION)
    if rows is None:
        return None, []
    read = next((row for row in rows if row.get("kind") == READ_KIND), None)
    return read, [row for row in rows if row.get("kind") == DOMAIN_KIND]


@register_coverage
def coverage(snapshot: dict[str, Any], *, window_days: int = 30, now: datetime) -> tuple[dict[str, str], dict[str, str]]:
    """(gaps, partials) for the rule: rule id to reason, empty when it was assessed in full."""
    del window_days  # configuration state: the window does not bound it
    read, domains = _read(snapshot)
    if read is None:
        return {RULE_ID: "section_absent"}, {}
    if read.get("state") != "read":
        return {RULE_ID: str(read.get("reason") or "not_assessed")}, {}
    count = read.get("federated_domain_count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        return {RULE_ID: "malformed_section"}, {}
    if read.get("collection_truncated"):
        return {RULE_ID: "fanout_truncated"}, {}
    if len(domains) != count or read.get("malformed_rows"):
        return {RULE_ID: "malformed_section"}, {}
    unread = sum(1 for row in domains if row.get("status") == "failed")
    malformed = sum(1 for row in domains if row.get("status") != "failed" and judge(row, now) is None)
    if count and unread + malformed == count:
        return {RULE_ID: "malformed_config" if malformed else "federation_config_unread"}, {}
    if malformed:
        return {}, {RULE_ID: f"malformed_config:{malformed}"}
    if unread:
        return {}, {RULE_ID: f"federation_config_unread:{unread}"}
    return {}, {}


@register
def federation_config(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    read, domains = _read(snapshot)
    if read is None or read.get("state") != "read":
        return out
    for record in domains:
        reasons = judge(record, now)
        if not reasons:
            continue
        domain = str(record.get("domain") or record.get("id"))
        out.append(
            finding(
                finding_id=f"breach:federation:{domain}",
                rule_id=RULE_ID,
                severity="high",
                title="A federated domain's configuration matches the Golden SAML pattern",
                collector="domains_hybrid",
                section=SECTION,
                record=record,
                affected=[domain],
                returned_value=reasons,
            )
        )
    return out

