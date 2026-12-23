from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_DNS_COLLECTORS = ("dns_posture", "google_dns_posture")


def _resolved_doh_endpoint(doh_endpoint: str | None) -> str | None:
    """The resolver DNS posture collection would use, or None when the configured value is not a usable URL."""
    from .dns_lookup import resolve_doh_endpoint

    try:
        return resolve_doh_endpoint(doh_endpoint)
    except ValueError:
        return None


def _resolver_text(doh_endpoint: str | None) -> str:
    from .dns_lookup import DOH_ENDPOINT_ENV, doh_resolver_disclosure

    endpoint = _resolved_doh_endpoint(doh_endpoint)
    if endpoint is None:
        # resolve_doh_endpoint refuses the value; never repeat it, it may carry a token.
        return (f"the configured DNS-over-HTTPS resolver (not shown: the value in {DOH_ENDPOINT_ENV} or the option "
                "is not a plain https:// URL)")
    return doh_resolver_disclosure(endpoint)


def dns_resolver_host(collectors: list[str], doh_endpoint: str | None = None) -> str | None:
    """Host of the DoH resolver that receives the tenant's domain names, or None when no DNS collector is selected."""
    if not set(_DNS_COLLECTORS).intersection(collectors):
        return None
    endpoint = _resolved_doh_endpoint(doh_endpoint)
    if endpoint is None:
        return None
    from .dns_lookup import doh_resolver_address

    address = doh_resolver_address(endpoint)
    return address.host if address else None


def collector_activity_notices(collectors: list[str], mode: str, doh_endpoint: str | None = None) -> list[str]:
    """Disclose planned side effects; selection does not prove a session or request succeeded.

    The DNS notices name the resolver from ``resolve_doh_endpoint(doh_endpoint)``: an explicit endpoint, else
    ``AUDITEX_DOH_ENDPOINT``, else Cloudflare. The last notice always holds the deselection switches.
    """
    if mode == "offline":
        return (["Offline replay: no Exchange Online PowerShell session or public DNS/HTTPS requests are made."]
                if {"exchange_policy", *_DNS_COLLECTORS}.intersection(collectors) else [])
    notices = []
    switches = []
    if "exchange_policy" in collectors:
        notices.append(
            "Selected Exchange policy collection opens an Exchange Online PowerShell session using app authentication "
            "(Exchange.ManageAsApp plus Global Reader on the service principal). "
            "Interactive, delegated and access-token authentication cannot open this session; a fresh PowerShell "
            "process cannot inherit the signed-in operator's session. "
            "Read-only Get-* commands. Alert and DLP policies are read in a Security & Compliance (IPPS) session, "
            "opened only in app-only certificate runs (Exchange.ManageAsApp on Microsoft Exchange Online Protection "
            "plus Global Reader); without it they are not assessed (ipps_session_not_opened)."
        )
    if "dns_posture" in collectors:
        notices.append(
            "Selected public DNS posture collection sends the tenant's domain names to "
            f"{_resolver_text(doh_endpoint)}. Only domain names, no user data, are sent to the resolver. "
            "SPF/DKIM/DMARC TXT lookups cover the tenant's Exchange accepted domains (coexistence excluded) "
            "when the same run collected them, else Graph verified domains with the Email service. "
            "Posture checks and MTA-STS policy HTTPS reads where advertised and public Entra OpenID discovery "
            "HTTPS reads stay on Graph-verified domains."
        )
    if {"exchange_policy", "dns_posture"}.intersection(collectors):
        switches.append(
            "Deselect either with --exclude exchange_policy or --exclude dns_posture, or both with "
            "--exclude exchange_policy,dns_posture. --collectors replaces the selection; "
            "--collector-preset config-only omits both. Exchange/DNS failures leave dependent policies "
            "not assessed with a coverage-gap reason and overall status partial. "
            "A skipped Security & Compliance read leaves the collector and run ok when other reads succeed."
        )
    if "google_dns_posture" in collectors:
        notices.append(
            f"Selected Google DNS posture collection sends TXT queries to {_resolver_text(doh_endpoint)}. "
            "It reads SPF, DMARC, MTA-STS, TLS-RPT, BIMI and up to eight DKIM selectors for verified base domains. "
            "DMARC also uses verified alias names and, when needed, parent DNS names. "
            "Only DNS names and the TXT query type are sent to the resolver."
        )
        switches.append(
            "Deselect it with --exclude google_dns_posture; --collectors replaces the selection, and the "
            "identity and collaboration presets omit it. DNS failures leave the DNS checks not assessed with a "
            "coverage-gap reason."
        )
    if notices:
        notices.append(" ".join(switches))
    return notices


def _event_rows(events: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    return [dict(item) for item in events or [] if isinstance(item, Mapping)]


# Review R088: Microsoft Graph read permissions that can read message, chat, note or file content. Auditex never
# reads content, but the permission's blast radius includes it, so it is not reported as plainly read-only.
M365_CONTENT_CAPABLE_SCOPES = frozenset(
    name.lower()
    for name in (
        "Sites.Read.All",
        "Files.Read",
        "Files.Read.All",
        "Group.Read.All",  # group conversations
        "Mail.Read",
        "Mail.Read.Shared",
        "Chat.Read",
        "Chat.Read.All",
        "ChatMessage.Read.All",
        "ChannelMessage.Read.All",
        "Notes.Read",
        "Notes.Read.All",
        "eDiscovery.Read.All",
    )
)


def classify_auth_scope(scope: str) -> str:
    value = str(scope or "").strip()
    lower = value.lower()
    if not value:
        return "unknown"
    from .scope_catalog import GOOGLE_SCOPE_NOTES

    # A scope that can read content is not "read only" because its name says so (Drive readonly reads file content).
    if GOOGLE_SCOPE_NOTES.get(value, {}).get("risk") == "content_capable":
        return "content_capable"
    if lower.rsplit("/", 1)[-1] in M365_CONTENT_CAPABLE_SCOPES:
        return "content_capable"
    if lower.endswith("/.default"):
        return "tenant_configured"
    if "readwrite" in lower or ".write" in lower or lower.endswith(".write"):
        return "write_capable"
    if "readonly" in lower or ".read." in lower or lower.endswith(".read") or lower.endswith(".read.all"):
        return "read_only"
    if lower.endswith(".readbasic.all"):
        return "read_only"
    return "write_capable"


def _scope_summary(auth_scopes: list[str] | None) -> dict[str, Any]:
    scopes = sorted({str(item) for item in auth_scopes or [] if str(item)})
    by_class: dict[str, list[str]] = {
        "read_only": [],
        "write_capable": [],
        "content_capable": [],
        "tenant_configured": [],
        "unknown": [],
    }
    for scope in scopes:
        by_class.setdefault(classify_auth_scope(scope), []).append(scope)
    return {
        "total": len(scopes),
        "read_only": by_class["read_only"],
        "write_capable": by_class["write_capable"],
        "content_capable": by_class["content_capable"],
        "tenant_configured": by_class["tenant_configured"],
        "unknown": by_class["unknown"],
    }


def build_data_handling_summary(
    *,
    platform: str,
    mode: str,
    plane: str,
    collectors: list[str],
    auth_scopes: list[str] | None = None,
    events: list[dict[str, Any]] | None = None,
    response_execute: bool = False,
    response_allow_write: bool = False,
    doh_endpoint: str | None = None,
    collection_notices: list[str] | None = None,
) -> dict[str, Any]:
    """``collection_notices`` replaces the notices derived from ``collectors`` (the Google run writes its own)."""
    event_rows = _event_rows(events)
    scope_summary = _scope_summary(auth_scopes)
    write_capable_scopes = scope_summary["write_capable"]
    write_actions = bool(plane == "response" and response_execute and response_allow_write)
    read_only = not write_actions
    provider_assertions: dict[str, Any] = {
        # Fixed values, not measurements; what was sent is in the observed ledger of api-inventory.json (Microsoft 365).
        "basis": "declared",
        "api_methods": "read_only" if read_only else "guarded_response",
        "body_or_file_content_reads": False,
        "raw_secret_capture": False,
        "write_capable_scopes_used_for_read_only_methods": bool(write_capable_scopes and read_only),
    }
    if platform == "google_workspace":
        provider_assertions.update(
            {
                "gmail_body_reads": False,
                "drive_file_content_reads": False,
                "drive_metadata_only": True,
                "gmail_settings_only": True,
            }
        )
    else:
        provider_assertions.update(
            {
                "mailbox_body_reads": False,
                "drive_file_content_reads": False,
                "graph_metadata_and_settings_only": plane != "response",
            }
        )

    return {
        "schema_version": "2026-04-21",
        "platform": platform or "m365",
        "mode": mode,
        "plane": plane,
        "collectors": list(collectors),
        "read_only": read_only,
        "content_reads": False,
        "write_actions": write_actions,
        "scope_risk": (
            "write_capable_scope_present"
            if write_capable_scopes
            else "content_capable_scope_present"
            if scope_summary["content_capable"]
            else "read_only_scopes"
        ),
        "auth_scope_summary": scope_summary,
        "write_capable_scopes": write_capable_scopes,
        "events": event_rows,
        "collection_notices": (
            [str(item) for item in collection_notices]
            if collection_notices is not None
            else collector_activity_notices(collectors, mode, doh_endpoint)
        ),
        "dns_resolver": dns_resolver_host(collectors, doh_endpoint) if mode != "offline" else None,
        "provider_assertions": provider_assertions,
    }
