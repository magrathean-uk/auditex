"""Parity section builders and views for the Exchange Online and DNS sections (slice E2).

A model section holds the rows the value rules read (the shape of the v3.9.1 vectors' ``sections``). Two views render
from the same sections, so a disagreement between the paths is a projection finding and never a different tenant:

* ``sample_view``: the collector payloads of an offline sample (``exchange_policy`` and ``dns_posture`` operations),
  which ``auditex run --offline`` replays and the in-memory projection reads.
* ``export_view``: the keys of a ScubaGear ``ProviderSettingsExport`` plus the command ledgers the loader needs.

``merge_views`` joins the views of several builder modules (this file, ``m365_security``, the AAD and collaboration
modules) into one sample or export. Internal and unshipped: local values only, no I/O.
"""
from __future__ import annotations

import copy
import re
from typing import Any

from .draw import Draw
from .model import REGISTRY, BuildContext
from .mutators import MISSING

PROVIDER = "m365"
LEDGER_EXO = "exo"
LEDGER_SECURITY = "securitysuite"
DOMAINS_KEY = "exo.domains"

# Section -> ``exchange_policy`` operation, for the sections the PowerShell adapters read by name.
EXO_OPERATIONS = {
    "accepted_domains": "acceptedDomains",
    "remote_domains": "remoteDomains",
    "transport_rule": "transportRules",
    "sharing_policy": "sharingPolicy",
    "dkim_config": "dkimSigningConfig",
    "transport_config": "transportConfig",
    "org_config": "organizationAuditConfig",
}
DNS_SECTIONS = ("spf_records", "dkim_records", "dmarc_records")
EXO_SECTIONS = (*EXO_OPERATIONS, *DNS_SECTIONS)
EXO_COMMANDS = (
    "Get-AcceptedDomain", "Get-RemoteDomain", "Get-TransportRule", "Get-SharingPolicy", "Get-DkimSigningConfig",
    "Get-TransportConfig", "Get-OrganizationConfig",
)

SCUBA_CONFIG = {"M365Environment": "commercial"}
SECURITY_COMMANDS = ("Get-AcceptedDomain", "Get-AntiPhishPolicy", "Get-MalwareFilterPolicy", "Get-HostedContentFilterPolicy")
_WORDS = ("harbour", "quarry", "lantern", "meridian", "saltmarsh", "copperfield", "ironbridge", "tidewater")
_NOUNS = ("freight", "textiles", "analytics", "foods", "logistics", "printworks", "marine", "dental")
_SPF = "v=spf1 include:spf.protection.outlook.com -all"
_DHS = "reports@dmarc.cyber.dhs.gov"


# Fields that name a row or a domain: a clean tenant keeps them, so rows stay unique and the DNS rows match the domains.
IDENTITY_KEYS = frozenset({"Name", "Identity", "DomainName", "Domain", "domain", "ParentPolicyName"})


def conform(default: Any, drawn: Any) -> Any:
    """``drawn`` with every value whose JSON type differs from ``default``'s put back to the default.

    A clean tenant takes pool values for variety, but the pools also hold the vectors' deliberate type errors (a null
    where a flag belongs, a number for a domain); those are boundary shapes and stay out of a clean tenant.
    """
    if isinstance(default, dict) and isinstance(drawn, dict):
        return {
            k: conform(v, drawn[k]) if k in drawn and k not in IDENTITY_KEYS else copy.deepcopy(v)
            for k, v in default.items()
        }
    if isinstance(default, list) and isinstance(drawn, list):
        if default and all(isinstance(item, dict) for item in default) and len(drawn) == len(default):
            return [conform(d, x) for d, x in zip(default, drawn, strict=True)]
        sample = next((item for item in default if item is not None), None)
        if sample is None:
            return drawn if all(isinstance(item, str) for item in drawn) else copy.deepcopy(default)
        return drawn if all(type(item) is type(sample) for item in drawn) else copy.deepcopy(default)
    if default is None:
        return drawn if drawn is None or isinstance(drawn, str) else None
    if type(default) is type(drawn):
        return drawn
    return copy.deepcopy(default)


def draw_rows(ctx: BuildContext, rows: list[dict[str, Any]]) -> Any:
    """A section's rows as drawn; a clean tenant's rows are conformed to the default types (see ``conform``)."""
    drawn = _draw_rows(ctx, rows)
    if ctx.drawer.mix.boundary == 0 and isinstance(drawn, list):
        return conform(rows, drawn)
    return drawn


def _draw_rows(ctx: BuildContext, rows: list[dict[str, Any]]) -> Any:
    """Decide a list of rows: the list itself (empty, oversize, duplicate and tied rows), then each row.

    A narrow row draws every field from its own pool. A wide row (more than eight fields) shares one pool key in the
    pools, which would mix types between fields, so it takes a whole-row draw first and per-field draws after.
    """
    drawer, section = ctx.drawer, ctx.section
    listed = ctx.pick("", rows, container=True)
    if drawer.mix.boundary == 0 and listed is not MISSING and not isinstance(listed, list):
        # The pools hold a whole section only when a vector wrote junk there (null, a number, text): a boundary shape,
        # so a clean tenant (no boundary draws) keeps its default list.
        listed = copy.deepcopy(rows)
    if listed is MISSING or listed != rows:
        return listed
    out: list[Any] = []
    for row in rows:
        if isinstance(row, dict) and len(row) > 8:
            whole = drawer.pick(section, "[]", row)
            if whole is MISSING:
                continue
            if whole != row:
                out.append(whole)
                continue
            item = {}
            for key, value in row.items():
                picked = drawer.fill(section, value, f"[].{key}")
                if picked is not MISSING:
                    item[key] = picked
            out.append(item)
        else:
            item = drawer.fill(section, row, "[]")
            if item is not MISSING:
                out.append(item)
    return out


# Read-level boundary draw (F1 coverage): a section absent from both views (no key in the export, no operation in the
# sample), as an export written by a ScubaGear release that did not yet read that key, or a run whose scope left the
# read out, leaves it. The projection marks it not collected on both paths (``required_evidence_section_not_collected``).
# A share of the section's boundary mix, so a clean tenant and a section outside the tenant's focus never draw it. Only
# the sections whose policies no other draw leaves uncollected; the licence reads, the Defender reads the sample derives
# the licence from, the DLP lists (the sample reads the DLP licence from them) and the service plans are left out,
# because the sample derives other facts from them.
SECTION_DROP_SHARE = 0.5
DROPPABLE = frozenset({
    "conditional_access_policies", "authentication_method", "authorization_policies", "risky_delegated_permission_classifications",
    "directory_settings", "app_management_policies", "default_app_management_policy", "domain_settings",
    "remote_domains", "org_config", "spf_records", "dkim_config", "dkim_records", "dmarc_records", "transport_config",
    "transport_rule", "accepted_domains", "environment_creation", "dlp_policies", "environment_list",
    "tenant_isolation", "anti_malware_policies", "anti_malware_rules", "protection_policy_rules",
    "anti_phish_policies", "anti_phish_rules",
    "defender_dlp_license", "protection_alerts", "admin_audit_log_config", "hosted_content_filter_policies",
    "hosted_content_filter_rules", "conn_filter", "SPO_tenant", "meeting_policies", "broadcast_policies",
    "federation_configuration", "client_configuration", "app_policies", "tenant_app_settings",
})


def droppable(section: str, build: Any) -> Any:
    """``build`` with the read-level drop (``SECTION_DROP_SHARE``) for a ``DROPPABLE`` section. The draw comes after
    every draw of the builder, so it moves no other value of the section."""
    if section not in DROPPABLE:
        return build

    def builder(ctx: BuildContext) -> Any:
        value = build(ctx)
        if value is not MISSING and ctx.rng.random() < ctx.drawer.mix.boundary * SECTION_DROP_SHARE:
            ctx.drawer.draws.append(Draw(section, "", "boundary", "not_collected"))
            return MISSING
        return value

    return builder


def tenant_domains(ctx: BuildContext) -> list[str]:
    """The tenant's accepted domains: one to three custom ones, the initial domain and its mail routing twin."""
    cached = ctx.shared.get(DOMAINS_KEY)
    if cached:
        return cached
    rng = ctx.rng
    slug = f"{rng.choice(_WORDS)}{rng.choice(_NOUNS)}{rng.randrange(100, 999)}"
    custom = [f"{slug}.example" if i == 0 else f"{rng.choice(_NOUNS)}{i}-{slug}.example" for i in range(rng.randint(1, 3))]
    domains = [*custom, f"{slug}.onmicrosoft.com", f"{slug}.mail.onmicrosoft.com"]
    ctx.shared[DOMAINS_KEY] = domains
    return domains


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def keep_domains(rows: Any, defaults: list[str], key: str) -> Any:
    """``rows`` with every row's ``key`` a text: a domain a resolver answers for or a cmdlet lists is a name, so a
    null or a number there is a shape no collector returns (the upstream Rego raises on it and the
    sample projection withholds it, so the paths could not be compared). A row that never had the key keeps none."""
    if not isinstance(rows, list):
        return rows
    out = []
    for position, row in enumerate(rows):
        if isinstance(row, dict) and key in row and not isinstance(row[key], str):
            row = {**row, key: defaults[position % len(defaults)]}
        out.append(row)
    return out


def keep_accepted_rows(rows: Any, defaults: list[str]) -> Any:
    """Accepted domain rows the sample projection can hold: a text ``DomainName`` and ``Name`` on every row, and one
    ``Name`` per row (it is the record key), so a drawn null, missing or repeated one is put right."""
    if not isinstance(rows, list):
        return rows
    out, seen = [], set()
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            out.append(row)
            continue
        fallback = defaults[position % len(defaults)]
        domain = row["DomainName"] if _text(row.get("DomainName")) else (row["Name"] if _text(row.get("Name")) else fallback)
        name = row["Name"] if _text(row.get("Name")) else domain
        while name in seen:
            name = f"{name}-{position}"
        seen.add(name)
        out.append({**row, "DomainName": domain, "Name": name})
    return out


def _accepted(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    return keep_accepted_rows(draw_rows(ctx, [{"DomainName": d, "Name": d} for d in domains]), domains)


def _remote_domains(ctx: BuildContext) -> Any:
    rows = [{"DomainName": "*", "AutoForwardEnabled": False}]
    if ctx.rng.random() < 0.5:
        rows.append({"DomainName": f"partner{ctx.rng.randrange(1, 9)}.example", "AutoForwardEnabled": ctx.rng.random() < 0.2})
    return draw_rows(ctx, rows)


def _transport_rule(ctx: BuildContext) -> Any:
    rows = [{"State": "Enabled", "Mode": "Enforce", "FromScope": "NotInOrganization", "PrependSubject": "[External] "}]
    if ctx.rng.random() < 0.5:
        rows.append({"State": "Disabled", "Mode": "Audit", "FromScope": None, "PrependSubject": None})
    return draw_rows(ctx, rows)


def _sharing_policy(ctx: BuildContext) -> Any:
    domains = ["Anonymous:CalendarSharingFreeBusyReviewer"]
    if ctx.rng.random() < 0.5:
        domains.append("*:CalendarSharingFreeBusySimple")
    default = {"Name": "Default Sharing Policy", "Domains": domains}
    drawn = draw_rows(ctx, [default])
    if ctx.drawer.mix.boundary == 0 and isinstance(drawn, list):
        # A clean tenant's entries are ones Exchange writes; a pooled unit-test entry is a boundary shape.
        drawn = [row if isinstance(row, dict) and _sharing_domains(row.get("Domains")) else copy.deepcopy(default)
                 for row in drawn]
    return drawn


def _dkim_config(ctx: BuildContext) -> Any:
    return draw_rows(ctx, [{"Domain": d, "Enabled": True} for d in tenant_domains(ctx)])


def _transport_config(ctx: BuildContext) -> Any:
    return draw_rows(ctx, [{"Name": tenant_domains(ctx)[-2], "SmtpClientAuthenticationDisabled": True}])


def _org_config(ctx: BuildContext) -> Any:
    name = tenant_domains(ctx)[-2]
    return draw_rows(ctx, [{"Identity": name, "Name": name, "AuditDisabled": False}])


def _spf(ctx: BuildContext) -> Any:
    domains = tenant_domains(ctx)
    rows = [{"domain": d, "compliant": True, "message": "SPF record found.", "rdata": [_SPF]} for d in domains]
    return keep_domains(draw_rows(ctx, rows), domains, "domain")


def _dkim_records(ctx: BuildContext) -> Any:
    key = "".join(ctx.rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(72))
    domains = tenant_domains(ctx)
    rows = draw_rows(ctx, [{"domain": d, "rdata": [f"v=DKIM1; k=rsa; p={key}"]} for d in domains])
    return keep_domains(rows, domains, "domain")


def _dmarc(ctx: BuildContext) -> Any:
    rows = []
    domains = tenant_domains(ctx)
    for d in domains:
        record = f"v=DMARC1; p=reject; pct=100; rua=mailto:{_DHS},mailto:dmarc@{d}; ruf=mailto:forensics@{d}"
        rows.append({"domain": d, "rdata": [record]})
    return keep_domains(draw_rows(ctx, rows), domains, "domain")


# The operator's ScubaGear configuration (F1 coverage): ScubaGear writes the M365Environment it ran with, one of
# commercial, gcc, gcchigh and dod. A tenant whose scuba_config takes boundary draws runs in a US Government cloud
# with ``ENV_SHARE``; every other tenant is commercial. The sample path derives the cloud from the tenant's own reads
# (OpenID discovery, licence SKUs), which the generator does not model, so a government tenant's scuba_config is
# export only (``export_only``).
ENVIRONMENTS = ("gcc", "gcchigh", "dod")
ENV_SHARE = 0.75


def _scuba_config(ctx: BuildContext) -> Any:
    if ctx.drawer.mix.boundary > 0 and ctx.rng.random() < ENV_SHARE:
        environment = ctx.rng.choice(ENVIRONMENTS)
        ctx.drawer.draws.append(Draw(ctx.section, "M365Environment", "boundary", "environment"))
        return {"M365Environment": environment}
    return dict(SCUBA_CONFIG)


def scuba_config(sections: dict[str, Any]) -> dict[str, Any]:
    """The tenant's scuba_config (commercial when the model has none)."""
    value = sections.get("scuba_config")
    return copy.deepcopy(value) if isinstance(value, dict) else dict(SCUBA_CONFIG)


REGISTRY.register(PROVIDER, "scuba_config", _scuba_config, order=29)

for _order, (_section, _builder) in enumerate((
    ("accepted_domains", _accepted), ("remote_domains", _remote_domains), ("transport_rule", _transport_rule),
    ("sharing_policy", _sharing_policy), ("dkim_config", _dkim_config), ("transport_config", _transport_config),
    ("org_config", _org_config), ("spf_records", _spf), ("dkim_records", _dkim_records), ("dmarc_records", _dmarc),
), start=30):
    REGISTRY.register(PROVIDER, _section, droppable(_section, _builder), order=_order)


def merge_views(*views: dict[str, Any]) -> dict[str, Any]:
    """Join views: a key two views share merges one level down (collector operations) or concatenates ledger lists."""
    merged: dict[str, Any] = {}
    for view in views:
        for key, value in view.items():
            current = merged.get(key)
            if isinstance(current, dict) and isinstance(value, dict):
                current.update(copy.deepcopy(value))
            elif isinstance(current, list) and isinstance(value, list):
                current.extend(item for item in value if item not in current)
            else:
                merged[key] = copy.deepcopy(value)
    return merged


def envelope(rows: Any, *, name: str = "") -> dict[str, Any]:
    """An operation envelope. ``name`` gives a row with no ``Name`` or ``Identity`` one (``<name>-<n>``), because the
    collector keys its normalised records by it; the rule fields are untouched and the projection drops the extra."""
    value = copy.deepcopy(rows)
    if name and isinstance(value, list):
        for position, row in enumerate(value):
            if isinstance(row, dict) and "Name" not in row and "Identity" not in row:
                row["Name"] = f"{name}-{position}"
    return {"value": value, "status": "ok"}


# What a run reads beside the fields an export carries: whether a rule or policy covers less than its settings say. The
# model holds none of it, so the sample states the plain case.
RUN_ONLY_FIELDS: dict[str, dict[str, Any]] = {
    "transport_rule": {"ConditionCount": 1, "ExceptionCount": 0},
    "safe_attachment_policies": {"Enable": True},
    "dlp_compliance_policies": {f"{location}LimitCount": 0 for location in (
        "ExchangeLocation", "SharePointLocation", "OneDriveLocation", "TeamsLocation", "EndpointDlpLocation")},
}


def with_run_fields(section: str, rows: Any) -> Any:
    fields = RUN_ONLY_FIELDS.get(section)
    if not fields or not isinstance(rows, list):
        return rows
    return [{**fields, **row} if isinstance(row, dict) else row for row in rows]


def sample_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The offline sample's ``exchange_policy`` and ``dns_posture`` operations for the sections this module owns."""
    policy = {EXO_OPERATIONS[s]: envelope(with_run_fields(s, sections[s]), name=EXO_OPERATIONS[s]) for s in EXO_OPERATIONS if s in sections}
    dns = {s: envelope(sections[s]) for s in DNS_SECTIONS if s in sections}
    view: dict[str, Any] = {}
    if policy:
        view["exchange_policy"] = policy
    if dns:
        view["dns_posture"] = dns
    return view


def object_rows(value: Any) -> bool:
    """Whether ``value`` is what a PowerShell read returns: a list of objects."""
    return isinstance(value, list) and all(isinstance(row, dict) for row in value)


def _is_text(value: Any) -> bool:
    return isinstance(value, str)


def _is_flag(value: Any) -> bool:
    return type(value) is bool


def _text_or_null(value: Any) -> bool:
    return value is None or isinstance(value, str)


def _texts(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


# Get-SharingPolicy writes each Domains entry as ``<domain>:<action>[, <action>...]``: the domain is ``*``, ``Anonymous``
# or a DNS name (optionally ``*.``-prefixed), each action one of the four SharingPolicyAction members, none twice
# (Set-SharingPolicy refuses anything else). The vectors' Rego unit-test entries (``domain1``, ``*:CalendarSharing``)
# are no read Exchange returns.
_SHARING_ACTIONS = frozenset(("CalendarSharingFreeBusySimple", "CalendarSharingFreeBusyDetail",
                              "CalendarSharingFreeBusyReviewer", "ContactsSharing"))
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_SHARING_DOMAIN = re.compile(rf"\*|Anonymous|(?:\*\.)?{_LABEL}(?:\.{_LABEL})+")


def _sharing_entry(entry: Any) -> bool:
    if not isinstance(entry, str):
        return False
    domain, separator, actions = entry.partition(":")
    parts = [part.strip() for part in actions.split(",")]
    return (bool(separator) and _SHARING_DOMAIN.fullmatch(domain) is not None and len(domain.removeprefix("*.")) <= 253
            and all(part in _SHARING_ACTIONS for part in parts) and len(set(parts)) == len(parts))


def _sharing_domains(value: Any) -> bool:
    return isinstance(value, list) and all(_sharing_entry(v) for v in value)


# Every property of a row an Exchange cmdlet or the DNS reader returns, with the type its object holds: a cmdlet writes
# all of an object's properties, each in its own type, so a row missing one or holding another type is no read.
ROW_TYPES: dict[str, dict[str, Any]] = {
    "accepted_domains": {"DomainName": _is_text, "Name": _is_text},
    "remote_domains": {"DomainName": _is_text, "AutoForwardEnabled": _is_flag},
    "transport_rule": {"State": _is_text, "Mode": _is_text, "FromScope": _text_or_null, "PrependSubject": _text_or_null},
    "sharing_policy": {"Name": _is_text, "Domains": _sharing_domains},
    "dkim_config": {"Domain": _is_text, "Enabled": _is_flag},
    "transport_config": {"Name": _is_text, "SmtpClientAuthenticationDisabled": _is_flag},
    "org_config": {"Identity": _is_text, "Name": _is_text, "AuditDisabled": _is_flag},
    "spf_records": {"domain": _is_text, "compliant": _is_flag, "message": _is_text, "rdata": _texts},
    "dkim_records": {"domain": _is_text, "rdata": _texts},
    "dmarc_records": {"domain": _is_text, "rdata": _texts},
}


def typed_rows(section: str, value: Any) -> bool:
    """Whether ``value`` is rows of the types ``ROW_TYPES`` names for ``section``."""
    spec = ROW_TYPES[section]
    return object_rows(value) and all(all(key in row and check(row[key]) for key, check in spec.items()) for row in value)


def export_only(sections: dict[str, Any]) -> list[str]:
    """The sections only the export can carry: a value that is not rows of the types the cmdlet returns (a null, text, a
    list holding a non-object, a flag as text) is a shape no Exchange or DNS collector returns, so the sample cannot hold
    that tenant."""
    held = [s for s in EXO_SECTIONS if s in sections and (
        not typed_rows(s, sections[s]) or (s in NEVER_EMPTY and sections[s] == []))]
    if scuba_config(sections) != SCUBA_CONFIG:
        held.append("scuba_config")
    return sorted(held)


# Get-RemoteDomain always returns the Default (``*``) row, so an empty read is none Exchange returns.
NEVER_EMPTY = ("remote_domains",)


def export_view(sections: dict[str, Any]) -> dict[str, Any]:
    """The ProviderSettingsExport keys for the sections this module owns, with the EXO command ledger."""
    view = {s: copy.deepcopy(sections[s]) for s in EXO_SECTIONS if s in sections}
    if view:
        # accepted_domains is read by both the EXO and the Security Suite rules, so both ledgers must stand.
        prefixes = (LEDGER_EXO, LEDGER_SECURITY) if "accepted_domains" in view else (LEDGER_EXO,)
        for prefix in prefixes:
            view[f"{prefix}_successful_commands"] = list(EXO_COMMANDS if prefix == LEDGER_EXO else SECURITY_COMMANDS)
            view[f"{prefix}_unsuccessful_commands"] = []
        # The operator's ScubaGear configuration (EXO 1.1 reads it): a run synthesises it, an export must carry it.
        view["scuba_config"] = scuba_config(sections)
    return view
