from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable
from datetime import UTC
from typing import Any
from urllib.parse import quote

from ..graph import GraphClient, GraphError
from .base import Collector, CollectorResult, run_graph_endpoints

SYNC_SAMPLE_LIMIT = 100
# Federated domains whose federationConfiguration is read; more than this is a truncated fan-out (not assessed).
FEDERATION_DOMAIN_LIMIT = 50
FEDERATION_KEY = "federationConfigurations"
# GET /domains/{id}/federationConfiguration (internalDomainFederation). Microsoft's permission table lists
# Domain-InternalFederation.Read.All as the least-privileged application permission; Directory.Read.All is not listed.
# https://learn.microsoft.com/en-us/graph/api/domain-list-federationconfiguration?view=graph-rest-1.0
FEDERATION_SCOPE = "Domain-InternalFederation.Read.All"
_REFUSED = {401: "unauthenticated", 403: "insufficient_permissions"}
# The fields kept from a federation configuration; certificates are cut to a summary (never stored whole).
_FEDERATION_TEXT_FIELDS = ("issuerUri", "passiveSignInUri", "activeSignInUri", "federatedIdpMfaBehavior")


def certificate_summary(value: Any) -> dict[str, Any] | None:
    """SHA-1 thumbprint (the form AD FS and Entra show), validity bounds and a subject hash of a Base64 DER certificate.

    ``None`` for anything that is not one (the configuration is then malformed, never read as a single certificate).
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        from cryptography import x509

        der = base64.b64decode("".join(value.split()), validate=True)
        cert = x509.load_der_x509_certificate(der)
        not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    except (binascii.Error, ValueError, TypeError):
        return None
    return {
        "thumbprint": hashlib.sha1(der, usedforsecurity=False).hexdigest().upper(),
        "not_before": not_before.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "not_after": not_after.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "subject_hash": hashlib.sha256(cert.subject.public_bytes()).hexdigest()[:16],
    }


def federation_summary(item: Any) -> dict[str, Any] | None:
    """One internalDomainFederation cut to the kept fields; ``None`` when it is not that shape (malformed)."""
    if not isinstance(item, dict):
        return None
    out: dict[str, Any] = {}
    for key in _FEDERATION_TEXT_FIELDS:
        value = item.get(key)
        if value is not None and not isinstance(value, str):
            return None
        if isinstance(value, str):
            out[key] = value[:512]
    signed = item.get("isSignedAuthenticationRequestRequired")
    if signed is not None and not isinstance(signed, bool):
        return None
    if signed is not None:
        out["isSignedAuthenticationRequestRequired"] = signed
    current = certificate_summary(item.get("signingCertificate"))
    if current is None or not out.get("issuerUri") or not out.get("passiveSignInUri"):
        return None
    out["signingCertificate"] = current
    nxt = item.get("nextSigningCertificate")
    if nxt is not None and nxt != "":
        summary = certificate_summary(nxt)
        if summary is None:
            return None
        out["nextSigningCertificate"] = summary
    return out


def read_federation_configurations(
    client: Any, domains: list[dict[str, Any]], domains_ok: bool,
    log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
) -> dict[str, Any]:
    """The federationConfiguration of each federated domain (GET only), bounded to FEDERATION_DOMAIN_LIMIT domains.

    The section always says what it read: ``state`` is ``not_assessed`` (with ``not_assessed_reason``) when the
    domain list was not read in full or the optional scope was refused; a domain whose read failed or answered with
    anything but exactly one well-formed configuration is kept with that ``status`` and no configuration, never as clear.
    """
    section: dict[str, Any] = {"value": [], "state": "read", "fanout_limit": FEDERATION_DOMAIN_LIMIT}
    if not domains_ok:
        section.update(state="not_assessed", not_assessed_reason="domains_unread")
        return section
    federated = sorted(
        str(item["id"]) for item in domains
        if isinstance(item.get("id"), str) and item["id"] and str(item.get("authenticationType") or "").lower() == "federated"
    )
    section["federated_domain_count"] = len(federated)
    if len(federated) > FEDERATION_DOMAIN_LIMIT:
        section.update(collection_truncated=True, truncation_reason="fanout_limit")
    for domain in federated[:FEDERATION_DOMAIN_LIMIT]:
        row: dict[str, Any] = {"domain": domain}
        path = f"/domains/{quote(domain, safe='')}/federationConfiguration"
        try:
            if client is None or not hasattr(client, "get_json"):
                raise GraphError("graph client unavailable", request=path)
            answer = client.get_json(path)
        except GraphError as exc:
            refused = _REFUSED.get(exc.status or 0)
            if refused:
                # The run's credential lacks the optional scope: every other domain would be refused the same way.
                # ``refusal_class``, not ``error_class``: an optional read's refusal must not read as the collector's own
                # section error (offline replay and resume would then mark domains_hybrid blocked).
                section.update(state="not_assessed", not_assessed_reason="scope_not_granted", refusal_class=refused, value=[])
                if log_event:
                    log_event("collector.optional_scope.refused", "Optional federation read refused", {"scope": FEDERATION_SCOPE})
                return section
            row.update(status="failed", error_class="read_failed")
            section["value"].append(row)
            continue
        values = answer.get("value") if isinstance(answer, dict) else None
        configs = [federation_summary(item) for item in values] if isinstance(values, list) else None
        if configs is None or len(configs) != 1 or configs[0] is None:
            row.update(status="malformed", error_class="malformed_response")
        else:
            row.update(status="ok", configuration=configs[0])
        section["value"].append(row)
    return section


class DomainsHybridCollector(Collector):
    name = "domains_hybrid"
    description = "Domain posture and sampled hybrid sync signals."
    required_permissions = [
        "Directory.Read.All",
    ]
    # Federation settings of federated domains (breach sweep); without it that signal is not assessed, never clear.
    optional_permissions = [FEDERATION_SCOPE]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            {
                "organization": {"endpoint": "/organization", "params": {}, "page": False},
                # Inline (no chunk sample): the federation fan-out needs every domain row, not a 20-row sample.
                "domains": {
                    "endpoint": "/domains",
                    "params": {"$select": "id,isDefault,isVerified,authenticationType,supportedServices"},
                    "apply_top": False,
                    "inline": True,
                },
                "syncSampleUsers": {
                    "endpoint": "/users",
                    "params": {
                        "$select": "id,userPrincipalName,onPremisesSyncEnabled,onPremisesImmutableId,onPremisesDomainName,onPremisesLastSyncDateTime"
                    },
                    # A sample by design: hybrid sync is judged from the first users, so this bound is not a gap.
                    "sample_limit": SYNC_SAMPLE_LIMIT,
                },
            },
            top=context.get("top"),
            page_size=context.get("page_size"),
            chunk_writer=context.get("chunk_writer"),
            log_event=context.get("audit_logger"),
        )
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = any(item.get("status") != "ok" for item in coverage)
        domains_section = payload.get("domains") if isinstance(payload.get("domains"), dict) else {}
        domain_rows = domains_section.get("value") if isinstance(domains_section.get("value"), list) else None
        # Every domain row must be in hand: a cut list or a sample (fewer rows than the read counted) is not assessed.
        counted = domains_section.get("item_count")
        domains_ok = (
            domain_rows is not None
            and not domains_section.get("collection_truncated")
            and not domains_section.get("sample_truncated")
            and not domains_section.get("chunk_files")
            and (counted is None or counted == len(domain_rows))
            and any(item.get("name") == "domains" and item.get("status") == "ok" for item in coverage)
        )
        # The optional read never changes the collector's own status: its outcome is the section's state, which the
        # breach rule reads (scope not granted, unread or malformed domains, a truncated fan-out are not assessed).
        payload[FEDERATION_KEY] = read_federation_configurations(
            client, [item for item in domain_rows or [] if isinstance(item, dict)], domains_ok, context.get("audit_logger"),
        )
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="Domains and hybrid collector partially completed" if partial else "",
            coverage=coverage,
        )
