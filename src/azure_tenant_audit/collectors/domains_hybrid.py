from __future__ import annotations

from collections.abc import Callable
from typing import Any
from urllib.parse import quote

from requests.exceptions import RequestException

from ..federation_evidence import (
    FEDERATION_DOMAIN_LIMIT,
    FEDERATION_ENDPOINT,
    FEDERATION_KEY,
    FEDERATION_SCOPE,
    dns_name,
    federation_coverage_row,
    federation_summary,
)
from ..graph import GraphClient, GraphError
from .base import Collector, CollectorResult, run_graph_endpoints

SYNC_SAMPLE_LIMIT = 100
_REFUSED = {401: "unauthenticated", 403: "insufficient_permissions"}


def _federation_grant(client: Any) -> bool | None:
    claims = client.token_claims() if hasattr(client, "token_claims") else {}
    grants = [claims.get(key) for key in ("app_roles", "delegated_scopes")] if isinstance(claims, dict) else []
    scopes = [value for value in grants if isinstance(value, list) and all(isinstance(item, str) for item in value)]
    if not scopes:
        return None
    return any(FEDERATION_SCOPE.casefold() == scope.casefold() for values in scopes for scope in values)


def _federated_domains(domains: list[Any]) -> list[str] | None:
    federated: list[str] = []
    seen: set[str] = set()
    for item in domains:
        domain = dns_name(item.get("id")) if isinstance(item, dict) else None
        if domain is None or "." not in domain or domain in seen:
            return None
        seen.add(domain)
        auth_type = item.get("authenticationType")
        if not isinstance(auth_type, str) or auth_type.lower() not in {"federated", "managed"}:
            return None
        if auth_type.lower() == "federated":
            federated.append(domain)
    return sorted(federated)


def read_federation_configurations(
    client: Any, domains: list[Any], domains_ok: bool,
    log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
) -> dict[str, Any]:
    """Read each admitted federated domain independently, with a tenant-wide fan-out bound."""
    section: dict[str, Any] = {"value": [], "state": "read", "fanout_limit": FEDERATION_DOMAIN_LIMIT}
    grant = _federation_grant(client)
    if grant is False:
        section.update(state="not_assessed", not_assessed_reason="scope_not_granted")
        return section
    federated = _federated_domains(domains) if domains_ok else None
    if federated is None:
        section.update(state="not_assessed", not_assessed_reason="domains_unread")
        return section
    section["federated_domain_count"] = len(federated)
    if len(federated) > FEDERATION_DOMAIN_LIMIT:
        section.update(collection_truncated=True, truncation_reason="fanout_limit",
                       omitted_domain_count=len(federated) - FEDERATION_DOMAIN_LIMIT)
    for domain in federated[:FEDERATION_DOMAIN_LIMIT]:
        row: dict[str, Any] = {"domain": domain}
        path = FEDERATION_ENDPOINT.format(id=quote(domain, safe=""))
        try:
            if not hasattr(client, "get_json"):
                raise GraphError("Graph client unavailable", request=path)
            answer = client.get_json(path)
        except GraphError as exc:
            refused = _REFUSED.get(exc.status)
            if refused and grant is None and not section["value"]:
                # With no readable grant and no previous domain result, a refusal is the only grant evidence.
                if log_event:
                    log_event("collector.optional_scope.refused", "Optional federation read refused", {"scope": FEDERATION_SCOPE})
                return {"state": "not_assessed", "not_assessed_reason": "scope_not_granted", "refusal_class": refused,
                        "fanout_limit": FEDERATION_DOMAIN_LIMIT, "federated_domain_count": len(federated), "value": []}
            row.update(status="failed", error_class=refused or "read_failed")
        except ValueError:
            row.update(status="failed", error_class="malformed_response")
        except RequestException:
            row.update(status="failed", error_class="transport_error")
        else:
            values = answer.get("value") if isinstance(answer, dict) and "@odata.nextLink" not in answer else None
            config = federation_summary(values[0], from_graph=True) if isinstance(values, list) and len(values) == 1 else None
            if config is None:
                row.update(status="malformed", error_class="malformed_response")
            else:
                row.update(status="ok", configuration=config)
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
        domain_rows: list[Any] = []
        pages_seen = False
        valid_pages = True
        continuation = False

        def observe_domain_page(page: dict[str, Any], selected: list[Any]) -> None:
            nonlocal pages_seen, valid_pages, continuation
            pages_seen = True
            values = page.get("value")
            next_link = page.get("@odata.nextLink")
            continuation = bool(next_link)
            if (
                not isinstance(values, list) or any(not isinstance(row, dict) for row in values)
                or (next_link is not None and (not isinstance(next_link, str) or not next_link))
            ):
                valid_pages = False
            domain_rows.extend(selected)

        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            {
                "organization": {"endpoint": "/organization", "params": {}, "page": False},
                "domains": {
                    "endpoint": "/domains",
                    "params": {"$select": "id,isDefault,isVerified,authenticationType,supportedServices"},
                    "apply_top": False,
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
            page_observers={"domains": observe_domain_page},
        )
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = any(item.get("status") != "ok" for item in coverage)
        domains_section = payload.get("domains") or {}
        if not pages_seen:
            domain_rows = domains_section.get("value")
        domains_ok = (
            valid_pages and not continuation and isinstance(domain_rows, list)
            and not domains_section.get("collection_truncated")
            and not domains_section.get("bounded_sample")
            and any(item.get("name") == "domains" and item.get("status") == "ok" for item in coverage)
        )
        section = read_federation_configurations(client, domain_rows or [], domains_ok, context.get("audit_logger"))
        payload[FEDERATION_KEY] = section
        coverage.append(federation_coverage_row(section))
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="Domains and hybrid collector partially completed" if partial else "",
            coverage=coverage,
        )
