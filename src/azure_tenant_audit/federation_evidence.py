"""Evidence retained from the optional Microsoft Graph federation configuration read."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from datetime import UTC, datetime
from ipaddress import IPv6Address
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .collection_gaps import SECTION_SCOPED

FEDERATION_KEY = "federationConfigurations"
FEDERATION_DOMAIN_LIMIT = 50
FEDERATION_ENDPOINT = "/domains/{id}/federationConfiguration"
# The least-privileged application permission for this list call.
# https://learn.microsoft.com/en-us/graph/api/domain-list-federationconfiguration?view=graph-rest-1.0
FEDERATION_SCOPE = "Domain-InternalFederation.Read.All"

_REFUSAL_CLASSES = frozenset({"unauthenticated", "insufficient_permissions"})
_ROW_ERRORS = _REFUSAL_CLASSES | {"read_failed", "transport_error", "malformed_response"}
_UNASSESSED_REASONS = frozenset({"scope_not_granted", "domains_unread", "malformed_section", "not_assessed"})
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_INVALID_URI_CHAR = re.compile(r"""[\s\x00-\x1f\x7f<>"{}|\\^`]|%(?![0-9a-fA-F]{2})""")
_URN = re.compile(r"urn:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?:[a-z0-9._:%+~/!$&'()*+,;=@-]+", re.IGNORECASE)
# Okta application identifiers are also used as bare or HTTPS-qualified issuers.
# https://help.okta.com/en-us/Content/Topics/Apps/Office365/Use_Okta_MFA_Azure_AD_MFA.htm
_OKTA_APP_ID = re.compile(r"exk[a-z0-9]{4,32}", re.IGNORECASE)
_THUMBPRINT = re.compile(r"[0-9a-fA-F]{40}")
_SUBJECT_HASH = re.compile(r"[0-9a-fA-F]{16}")
_CERT_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})")


def dns_name(value: Any) -> str | None:
    """A canonical DNS name suitable for a Graph domain ID."""
    if not isinstance(value, str) or not value or len(value) > 254:
        return None
    try:
        name = value.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        return None
    if len(name) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name


def okta_app_id(value: str) -> bool:
    return _OKTA_APP_ID.fullmatch(value) is not None


def federation_uri(value: Any, *, issuer: bool = False) -> str | None:
    """Validate an endpoint or issuer, keeping only the scheme, host and path (or an opaque issuer)."""
    if not isinstance(value, str) or not value or len(value) > 4096 or _INVALID_URI_CHAR.search(value):
        return None
    if issuer:
        opaque = value.partition("#")[0].partition("?")[0]
        if len(opaque) <= 512 and (_URN.fullmatch(opaque) or okta_app_id(value)):
            return opaque
    try:
        parts = urlsplit(value)
        # urllib does not check port syntax or range until the property is read.
        port = parts.port
        authority = parts.netloc.rsplit("@", 1)[-1]
        if parts.scheme not in ("http", "https") or authority.endswith(":") or port == 0:
            return None
        hostname = parts.hostname
        if authority.startswith("[") and hostname and ":" in hostname and "%" not in hostname:
            # urlsplit also accepts bracketed IPvFuture; keep only valid IPv6 literals.
            address, _, suffix = authority.partition("]")
            if suffix and not suffix.startswith(":"):
                return None
            host = f"[{IPv6Address(address[1:]).compressed}]"
        else:
            host = dns_name(hostname)
            if not host or "[" in authority or "]" in authority:
                return None
    except ValueError:
        return None
    kept = urlunsplit((parts.scheme, host, parts.path, "", ""))
    return kept if len(kept) <= 512 else None


def certificate_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _CERT_TIME.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _iso_utc(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def certificate_summary(value: Any) -> dict[str, str] | None:
    """Keep a SHA-1 DER thumbprint, validity dates and a hash of the certificate's DER subject."""
    if isinstance(value, dict):
        thumbprint, subject = value.get("thumbprint"), value.get("subject_hash")
        start, end = certificate_time(value.get("not_before")), certificate_time(value.get("not_after"))
        if (
            not isinstance(thumbprint, str) or not _THUMBPRINT.fullmatch(thumbprint)
            or not isinstance(subject, str) or not _SUBJECT_HASH.fullmatch(subject)
            or start is None or end is None or end <= start
        ):
            return None
        return {"thumbprint": thumbprint.upper(), "not_before": _iso_utc(start), "not_after": _iso_utc(end),
                "subject_hash": subject.lower()}
    if not isinstance(value, str) or not value.strip():
        return None
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm

    try:
        der = base64.b64decode("".join(value.split()), validate=True)
        cert = x509.load_der_x509_certificate(der)
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        subject_hash = hashlib.sha256(cert.subject.public_bytes()).hexdigest()[:16]
    except (binascii.Error, ValueError, TypeError, OverflowError, UnsupportedAlgorithm):
        return None
    if end <= start:
        return None
    return {
        "thumbprint": hashlib.sha1(der, usedforsecurity=False).hexdigest().upper(),
        "not_before": _iso_utc(start),
        "not_after": _iso_utc(end),
        "subject_hash": subject_hash,
    }


def federation_summary(item: Any, *, from_graph: bool = False) -> dict[str, Any] | None:
    """Validate and minimise a configuration (live Graph fields or a previously minimised copy)."""
    if not isinstance(item, dict):
        return None
    issuer = federation_uri(item.get("issuerUri"), issuer=True)
    passive = federation_uri(item.get("passiveSignInUri"))
    certificate = item.get("signingCertificate")
    current = certificate_summary(certificate) if not from_graph or isinstance(certificate, str) else None
    if issuer is None or passive is None or current is None:
        return None
    out: dict[str, Any] = {"issuerUri": issuer, "passiveSignInUri": passive, "signingCertificate": current}
    if item.get("activeSignInUri") is not None:
        active = federation_uri(item["activeSignInUri"])
        if active is None:
            return None
        out["activeSignInUri"] = active
    behaviour = item.get("federatedIdpMfaBehavior")
    if behaviour is not None:
        if behaviour not in ("acceptIfMfaDoneByFederatedIdp", "enforceMfaByFederatedIdp",
                             "rejectMfaByFederatedIdp", "unknownFutureValue"):
            return None
        out["federatedIdpMfaBehavior"] = behaviour
    signed = item.get("isSignedAuthenticationRequestRequired")
    if signed is not None:
        if not isinstance(signed, bool):
            return None
        out["isSignedAuthenticationRequestRequired"] = signed
    nxt = item.get("nextSigningCertificate")
    if nxt is not None and nxt != "":
        summary = certificate_summary(nxt) if not from_graph or isinstance(nxt, str) else None
        if summary is None:
            return None
        out["nextSigningCertificate"] = summary
    return out


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def sanitise_federation_section(section: Any) -> dict[str, Any]:
    """The same allowlist for live raw, offline sample copies and normalised federation evidence."""
    malformed = {"state": "not_assessed", "not_assessed_reason": "malformed_section", "value": []}
    if not isinstance(section, dict) or not isinstance(section.get("value"), list):
        return malformed
    count = _count(section.get("federated_domain_count"))
    out: dict[str, Any] = {"value": [], "fanout_limit": FEDERATION_DOMAIN_LIMIT}
    if count is not None:
        out["federated_domain_count"] = count
    state = section.get("state")
    if state == "not_assessed":
        reason = section.get("not_assessed_reason")
        refusal = section.get("refusal_class")
        out.update(state=state, not_assessed_reason=reason if isinstance(reason, str) and reason in _UNASSESSED_REASONS else "not_assessed")
        if isinstance(refusal, str) and refusal in _REFUSAL_CLASSES:
            out["refusal_class"] = refusal
        return out
    if state != "read" or count is None or type(section.get("collection_truncated", False)) is not bool:
        return malformed

    out["state"] = "read"
    malformed_rows = _count(section.get("malformed_rows")) or 0
    rows: dict[str, dict[str, Any]] = {}
    duplicates: set[str] = set()
    for item in section["value"]:
        domain = dns_name(item.get("domain")) if isinstance(item, dict) else None
        if domain is None or "." not in domain:
            malformed_rows += 1
            continue
        if domain in rows:
            malformed_rows += 1 if domain in duplicates else 2
            duplicates.add(domain)
            continue
        status = item.get("status")
        row: dict[str, Any] = {"domain": domain, "status": "malformed"}
        if status == "ok":
            config = federation_summary(item.get("configuration"))
            if config is not None:
                row.update(status="ok", configuration=config)
        elif status == "failed":
            row["status"] = "failed"
        error = item.get("error_class")
        if row["status"] != "ok" and isinstance(error, str) and error in _ROW_ERRORS:
            row["error_class"] = error
        rows[domain] = row
    out["value"] = [row for domain, row in rows.items() if domain not in duplicates]
    if malformed_rows:
        out["malformed_rows"] = malformed_rows
    if section.get("collection_truncated"):
        out.update(collection_truncated=True, truncation_reason="fanout_limit",
                   omitted_domain_count=max(0, count - len(out["value"]) - malformed_rows))
    return out


def federation_coverage_row(section: dict[str, Any]) -> dict[str, Any]:
    """Declare the optional GET and confine any incomplete read to its own section."""
    values = section["value"]
    truncated = section.get("collection_truncated") is True
    skipped = section["state"] == "not_assessed"
    status = "skipped" if skipped else "ok"
    reason = section.get("not_assessed_reason")
    if not skipped:
        if truncated:
            status, reason = "partial", "fanout_limit"
        elif (
            section.get("malformed_rows") or len(values) != section.get("federated_domain_count")
            or any(row["status"] != "ok" for row in values)
        ):
            status, reason = "partial", "federation_config_unread"
    return {
        "collector": "domains_hybrid", "type": "graph", "name": FEDERATION_KEY,
        "endpoint": FEDERATION_ENDPOINT, "method": "GET", "api_version": "v1.0",
        "optional_permissions": [FEDERATION_SCOPE], "status": status, "reason": reason,
        SECTION_SCOPED: True, "item_count": len(values),
        **({"collection_truncated": True, "truncation_reason": "fanout_limit",
            "fanout_total": section["federated_domain_count"]} if truncated else {}),
    }
