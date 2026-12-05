"""Federation configuration (W2-4, ``m365.federation_configuration``): the Golden SAML plants, traps and gaps.

A federated domain gets the ``domains_hybrid.federationConfigurations`` row the collector writes: certificates as
summaries only (SHA-1 thumbprint, validity dates, subject hash), never a whole certificate. Every federated domain of a
tenant gets an ordinary single-certificate configuration unless a plant, trap or gap sets its own.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from .core import iso
from .m365 import Tenant, add_domain

SIGNAL = "m365.federation_configuration"
RULE_ID = "breach.federation_config_suspicious"
# The collector's bound (azure_tenant_audit.collectors.domains_hybrid.FEDERATION_DOMAIN_LIMIT).
FANOUT_LIMIT = 50


def _hex(t: Tenant, length: int) -> str:
    return "".join(t.rng.choice("0123456789ABCDEF") for _ in range(length))


def certificate(t: Tenant, start: datetime, end: datetime, subject: str | None = None) -> dict[str, Any]:
    return {"thumbprint": _hex(t, 40), "not_before": iso(start), "not_after": iso(end), "subject_hash": subject or _hex(t, 16).lower()}


def adfs_config(t: Tenant, domain: str, *, current: dict[str, Any] | None = None) -> dict[str, Any]:
    host = f"sts.{domain}"
    return {
        "issuerUri": f"http://{host}/adfs/services/trust",
        "passiveSignInUri": f"https://{host}/adfs/ls/",
        "activeSignInUri": f"https://{host}/adfs/services/trust/2005/usernamemixed",
        "federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp",
        "isSignedAuthenticationRequestRequired": False,
        "signingCertificate": current or certificate(t, t.old(100, 300), t.later(120, 600)),
    }


def okta_config(t: Tenant) -> dict[str, Any]:
    """Okta uses the same application ID on its issuer host and the organisation's sign-in endpoint."""
    app = f"exk{_hex(t, 17).lower()}"
    return {
        "issuerUri": f"http://www.okta.com/{app}",
        "passiveSignInUri": f"https://{t.slug}.okta.com/app/office365/{app}/sso/wsfed/passive",
        "activeSignInUri": f"https://{t.slug}.okta.com/app/office365/{app}/sso/wsfed/active",
        "federatedIdpMfaBehavior": "enforceMfaByFederatedIdp",
        "isSignedAuthenticationRequestRequired": False,
        "signingCertificate": certificate(t, t.old(100, 300), t.later(120, 600)),
    }


def federated_domain(t: Tenant, name: str, config: dict[str, Any] | None = None) -> str:
    add_domain(t, name, "Federated")
    if config is not None:
        t.federation_configs[name] = config
    return name


def federation_section(t: Tenant) -> dict[str, Any]:
    """The raw section the collector writes, from the tenant's federated domains (domain-name order, bounded)."""
    federated = sorted(d["id"] for d in t.domains if d["authenticationType"] == "Federated")
    section: dict[str, Any] = {"value": [], "state": "read", "fanout_limit": FANOUT_LIMIT, "federated_domain_count": len(federated)}
    if t.federation_gap == "scope_missing":
        section.update(state="not_assessed", not_assessed_reason="scope_not_granted", refusal_class="insufficient_permissions")
        return section
    if len(federated) > FANOUT_LIMIT:
        section.update(collection_truncated=True, truncation_reason="fanout_limit",
                       omitted_domain_count=len(federated) - FANOUT_LIMIT)
    for name in federated[:FANOUT_LIMIT]:
        if name in t.federation_malformed:
            section["value"].append({"domain": name, "status": "malformed", "error_class": "malformed_response"})
            continue
        config = t.federation_configs.get(name) or t.federation_configs.setdefault(name, adfs_config(t, name))
        section["value"].append({"domain": name, "status": "ok", "configuration": config})
    return section


def plant_federation_configuration(t: Tenant) -> dict[str, Any]:
    """Golden SAML: a rogue second signing certificate, or an issuer on a host the sign-in page is not on."""
    name = f"corp-{t.slug}.example"
    config = adfs_config(t, name)
    if t.rng.random() < 0.5:
        # Another subject, added inside the window, while the current certificate is months from expiry.
        config["nextSigningCertificate"] = certificate(t, t.recent(), t.later(300, 700))
        kind = "rogue_second_certificate"
    else:
        config["issuerUri"] = f"http://sts.{t.slug}-sso.example/adfs/services/trust"
        kind = "issuer_mismatch"
    federated_domain(t, name, config)
    return {"kind": kind, "rule_ids": [RULE_ID], "object_ids": [name]}


def trap_single_certificate(t: Tenant) -> tuple[str, list[str]]:
    """An ordinary federated domain: one certificate, issuer on the sign-in host (AD FS) or Okta's own pattern."""
    name = f"sso-{t.slug}.example"
    federated_domain(t, name, adfs_config(t, name) if t.rng.random() < 0.5 else okta_config(t))
    return SIGNAL, [name]


def trap_rollover(t: Tenant) -> tuple[str, list[str]]:
    """AD FS automatic rollover: the current certificate ends within 20 days and the next one, same subject, is published."""
    name = f"sso-{t.slug}.example"
    subject = _hex(t, 16).lower()
    ends = t.as_of + timedelta(days=t.rng.uniform(5, 20))
    current = certificate(t, ends - timedelta(days=365), ends, subject)
    config = adfs_config(t, name, current=current)
    starts = ends - timedelta(days=t.rng.uniform(5, 15))
    config["nextSigningCertificate"] = certificate(t, starts, starts + timedelta(days=365), subject)
    federated_domain(t, name, config)
    return SIGNAL, [name]


def trap_managed_domain(t: Tenant) -> tuple[str, list[str]]:
    """A managed (cloud-authenticated) domain: no federation settings to read, nothing to judge."""
    name = f"cloud-{t.slug}.example"
    add_domain(t, name)
    return SIGNAL, [name]


GAP_MODES = {
    "scope_missing": ("not_assessed", "scope_not_granted"),
    "malformed_config": ("not_assessed", "malformed_config"),
    "fanout_truncated": ("partial", "fanout_truncated:1"),
}


def apply_federation_gap(t: Tenant) -> dict[str, Any]:
    """Refused read (403), a configuration that is not the expected shape, or more federated domains than the bound."""
    mode = t.rng.choice(sorted(GAP_MODES))
    name = federated_domain(t, f"sso-{t.slug}.example")
    if mode == "scope_missing":
        t.federation_gap = mode
    elif mode == "malformed_config":
        t.federation_malformed.add(name)
    else:
        for number in range(FANOUT_LIMIT):
            federated_domain(t, f"sso{number:02d}-{t.slug}.example")
    status, reason = GAP_MODES[mode]
    return {"signal": SIGNAL, "mode": mode, "status": status, "reason": reason}
