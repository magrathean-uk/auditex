"""Detect suspicious issuer relationships and second signing certificates in Entra federation settings."""
from __future__ import annotations

from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

from ..federation_evidence import (
    certificate_summary,
    certificate_time,
    dns_name,
    federation_uri,
    okta_app_id,
)
from . import register, register_coverage
from ._build import finding, records

SECTION = "domain_federation_configs"
RULE_ID = "breach.federation_config_suspicious"
READ_KIND = "domain_federation_read"
DOMAIN_KIND = "domain_federation_configuration"
# AD FS generates the next certificate 20 days before expiry (CertificateGenerationThreshold) and promotes it 5 days
# later; Okta and Ping publish the next key weeks ahead. 45 days covers both with room.
ROLLOVER_DAYS = 45
# Common structured country-code registries and private multi-tenant suffixes. Where the boundary cannot
# be inferred from the host names, leave the issuer comparison unjudged. No suffix data is fetched at runtime.
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "ltd", "net", "org", "plc", "ne", "or", "go"})
_PRIVATE_SUFFIXES = (
    "github.io", "azurewebsites.net", "cloudapp.net", "herokuapp.com",
    "okta.com", "oktapreview.com", "okta-emea.com", "appspot.com", "pages.dev",
    "vercel.app", "netlify.app", "onmicrosoft.com", "sharepoint.com", "cloudfront.net",
)
MISMATCH = "issuer_host_mismatch"
SECOND_CERT = "second_signing_certificate"


def _under(host: str, domain: str) -> bool:
    return host == domain or host.endswith(f".{domain}")


def _private_scope(host: str) -> tuple[str, str] | None:
    for suffix in _PRIVATE_SUFFIXES:
        if _under(host, suffix):
            prefix = host.removesuffix(suffix).rstrip(".")
            return suffix, prefix.rsplit(".", 1)[-1]
    return None


def _base_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels[-1]) == 2 and len(labels) >= 3 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _issuer_matches(domain: str, issuer: str, passive: str) -> bool | None:
    """Whether the issuer is consistent with the domain or sign-in endpoint. Unknown returns None."""
    issuer_parts, passive_parts = urlsplit(issuer), urlsplit(passive)
    iss, sign_in = issuer_parts.hostname, passive_parts.hostname
    if not iss or not sign_in or (okta_app_id(iss) and issuer_parts.path in ("", "/")):
        return None
    # AD FS multi-domain trust derives IssuerUri from the federated domain, even when the service is on another one.
    # https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-install-multiple-domains
    if iss == sign_in or _under(iss, domain):
        return True
    issuer_scope, passive_scope = _private_scope(iss), _private_scope(sign_in)
    if issuer_scope or passive_scope:
        if issuer_scope == passive_scope and issuer_scope and issuer_scope[1]:
            return True
        # Okta can use its product host for the issuer. Match the app identifier in both documented URI shapes.
        # https://help.okta.com/en-us/Content/Topics/Apps/Office365/Use_Okta_MFA_Azure_AD_MFA.htm
        app = issuer_parts.path.strip("/")
        if (
            iss == "www.okta.com" and passive_scope and passive_scope[0] == "okta.com"
            and okta_app_id(app) and passive_parts.path.startswith(f"/app/office365/{app}/sso/wsfed/")
        ):
            return True
        return None
    for host in (iss, sign_in):
        try:
            ip_address(host)
        except ValueError:
            if "." not in host:
                return None
        else:
            return False
    issuer_base, passive_base = _base_domain(iss), _base_domain(sign_in)
    if issuer_base != passive_base:
        return False
    # A deeper subtree under an unclassified country-code registry may itself be a public suffix.
    if len(issuer_base.rsplit(".", 1)[-1]) == 2 and issuer_base.count(".") == 1:
        if max(iss.count("."), sign_in.count(".")) > 2:
            return None
    return True


def judge(record: dict[str, Any], now: datetime) -> tuple[list[str], bool] | None:
    """Return suspicious reasons and whether the issuer was unjudged, or None for a malformed row."""
    if record.get("status") != "ok":
        return None
    domain = dns_name(record.get("domain"))
    issuer = federation_uri(record.get("issuer_uri"), issuer=True)
    passive = federation_uri(record.get("passive_sign_in_uri"))
    current = record.get("signing_certificate")
    if not domain or issuer is None or passive is None or not isinstance(current, dict) or not certificate_summary(current):
        return None
    consistent = _issuer_matches(domain, issuer, passive)
    reasons = [MISMATCH] if consistent is False else []
    nxt = record.get("next_signing_certificate")
    if nxt is not None:
        if not isinstance(nxt, dict) or not certificate_summary(nxt):
            return None
        if str(nxt["thumbprint"]).upper() == str(current["thumbprint"]).upper():
            # Graph returns the current certificate in both fields when no rollover is pending (List
            # internalDomainFederations, v1.0 response example): one certificate, not a second signer.
            return reasons, consistent is None
        current_start, current_end = certificate_time(current["not_before"]), certificate_time(current["not_after"])
        next_start, next_end = certificate_time(nxt["not_before"]), certificate_time(nxt["not_after"])
        rollover = (
            nxt["subject_hash"].lower() == current["subject_hash"].lower()
            and current_start <= next_start <= current_end < next_end
            and timedelta(0) <= current_end - now <= timedelta(days=ROLLOVER_DAYS)
        )
        if not rollover:
            reasons.append(SECOND_CERT)
    return reasons, consistent is None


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
    if read.get("malformed_rows"):
        return {RULE_ID: "malformed_section"}, {}
    if read.get("collection_truncated") is True:
        omitted = read.get("omitted_domain_count", count - len(domains))
        if type(omitted) is not int or omitted <= 0 or len(domains) + omitted != count:
            return {RULE_ID: "malformed_section"}, {}
        return {}, {RULE_ID: f"fanout_truncated:{omitted}"}
    if len(domains) != count:
        return {RULE_ID: "malformed_section"}, {}
    unread = malformed = issuer_unjudged = 0
    for row in domains:
        if row.get("status") == "failed":
            unread += 1
            continue
        assessment = judge(row, now)
        if assessment is None:
            malformed += 1
        elif assessment[1]:
            issuer_unjudged += 1
    missing = unread + malformed + issuer_unjudged
    if not missing:
        return {}, {}
    reason, number = (
        ("malformed_config", malformed) if malformed else
        ("federation_config_unread", unread) if unread else
        ("issuer_not_judged", issuer_unjudged)
    )
    if missing == count:
        return {RULE_ID: reason}, {}
    return {}, {RULE_ID: f"{reason}:{number}"}


@register
def federation_config(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    read, domains = _read(snapshot)
    if read is None or read.get("state") != "read":
        return out
    for record in domains:
        assessment = judge(record, now)
        if assessment is None or not assessment[0]:
            continue
        reasons, _issuer_unjudged = assessment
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
