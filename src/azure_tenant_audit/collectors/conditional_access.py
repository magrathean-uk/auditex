from __future__ import annotations

import time
from contextlib import nullcontext
from typing import Any
from urllib.parse import quote

from ..collection_gaps import (
    REASON_FANOUT_LIMIT,
    fanout_gap_row,
    sampling,
)
from ..conditional_access_plans import (
    NOT_OFFERED_REASON,
    PLAN_RULES,
    PLANS,
    plans_not_offered,
)
from ..graph import GraphClient, graph_url
from ._endpoint_reads import (
    collector_partial,
    mark_section_scoped,
    scoped_gap_message,
)
from .base import Collector, CollectorResult, run_graph_endpoints

# Policy plans (preview) exist only on the Graph beta API. A tenant has few, and each needs one more read for its rules:
# past this many the rest are a fan-out gap. An access check reads the rules of one plan.
PLANS_ENDPOINT = "/identity/conditionalAccess/plans"
PLAN_RULES_ENDPOINT = f"{PLANS_ENDPOINT}/{{id}}/rules"
PLAN_FANOUT_LIMIT = 100
PLAN_SAMPLE_LIMIT = 1
# Auditex only learns whether a rule is enabled, so no name, condition or control of a rule is kept.
_PLAN_FIELDS = ("id", "displayName")
_RULE_FIELDS = ("id", "state")


def _kept(row: Any, fields: tuple[str, ...]) -> dict[str, Any]:
    """The fields the reading needs. A row that is no object keeps none, so it never reads as a disabled rule."""
    return {key: row[key] for key in fields if key in row} if isinstance(row, dict) else {}


class ConditionalAccessCollector(Collector):
    name = "conditional_access"
    description = "Conditional Access policies, security defaults, policy plans, named locations, and advanced policy dependencies."
    required_permissions = [
        "Policy.Read.All",
        "Directory.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        top = context.get("top")
        page_size = context.get("page_size")

        queries = {
            "conditionalAccessPolicies": {
                "endpoint": "/identity/conditionalAccess/policies",
                "params": {},
            },
            "identitySecurityDefaultsEnforcementPolicy": {
                # Singleton read: security defaults are an alternative to Conditional Access for MFA.
                "endpoint": "/policies/identitySecurityDefaultsEnforcementPolicy",
                "page": False,
                "params": {},
            },
            "namedLocations": {
                "endpoint": "/identity/conditionalAccess/namedLocations",
                "params": {},
            },
            "authenticationStrengthPolicies": {
                "endpoint": "/policies/authenticationStrengthPolicies",
                "params": {},
                # Live tenants reject $top here ("Query option 'Top' is not allowed").
                "apply_top": False,
            },
            "authenticationContextClassReferences": {
                "endpoint": "/identity/conditionalAccess/authenticationContextClassReferences",
                "params": {},
                # Live tenants reject $top here ("Query option 'Top' is not allowed").
                "apply_top": False,
            },
        }
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            queries,
            top=top,
            page_size=page_size,
            chunk_writer=context.get("chunk_writer"),
            log_event=context.get("audit_logger"),
        )
        # The policy plans are evidence of their own: the answers they can change say so themselves, so a refused, cut or
        # missing plan read stays in its section and does not make the policies and security defaults incomplete.
        coverage.extend(self._policy_plans(client, payload, top=top, log_event=context.get("audit_logger")))
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = collector_partial(coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message=(
                "conditional access collector completed with partial errors"
                if partial
                # A plan list that the tenant is not offered is a skip, and nothing in it was left unread.
                else scoped_gap_message("Conditional Access collector", [row for row in coverage if row.get("status") != "skipped"])
            ),
            coverage=coverage,
        )

    def _policy_plans(self, client: GraphClient, payload: dict[str, Any], *, top: Any, log_event: Any) -> list[dict[str, Any]]:
        """Read the policy plans and the state of their rules into ``payload``; return their section-scoped coverage rows."""
        spec = {
            "api_version": "beta",
            "params": {},
            # The other Conditional Access lists reject $top ("Query option 'Top' is not allowed").
            "apply_top": False,
        }
        lists, coverage = run_graph_endpoints(
            self.name, client, {PLANS: {**spec, "endpoint": PLANS_ENDPOINT}}, top=top, log_event=log_event)
        mark_section_scoped(coverage)
        section, row = lists[PLANS], coverage[0]
        if plans_not_offered(row):
            # Nothing to measure in this tenant: recorded as such, never as an empty list and never as a failed read.
            payload[PLANS] = {"value": [], "status": "skipped", "reason": NOT_OFFERED_REASON}
            row.update(status="skipped", reason=NOT_OFFERED_REASON, error_class=None, error=None)
            return coverage
        payload[PLANS] = section
        if not isinstance(section.get("value"), list):
            return coverage
        section["value"] = [_kept(plan, _PLAN_FIELDS) for plan in section["value"]]
        usable = [plan["id"] for plan in section["value"] if isinstance(plan.get("id"), str) and plan["id"]]
        if len(usable) < len(section["value"]) and row["status"] == "ok":
            row.update(status="partial", error_class="incomplete_evidence", error=f"{PLANS}: a plan without an identifier was returned.")
        plan_ids = list(dict.fromkeys(usable))
        if plan_ids:
            coverage.extend(self._plan_rules(client, payload, plan_ids, spec, top=top, log_event=log_event))
        return coverage

    def _plan_rules(
        self, client: GraphClient, payload: dict[str, Any], plan_ids: list[str], spec: dict[str, Any], *, top: Any, log_event: Any
    ) -> list[dict[str, Any]]:
        """One GET per plan for its rules, kept as one row per plan; one coverage row for them all."""
        started = time.perf_counter()
        limit = PLAN_SAMPLE_LIMIT if sampling() else PLAN_FANOUT_LIMIT
        targets = {f"{PLAN_RULES}:{plan_id}": plan_id for plan_id in plan_ids[:limit]}
        # The id is a path segment: every reserved character is encoded, so it cannot change the request.
        specs = {
            name: {**spec, "endpoint": PLAN_RULES_ENDPOINT.format(id=quote(plan_id, safe=""))} for name, plan_id in targets.items()}
        # A throttled service is not waited for once per plan.
        with client.shared_wait() if hasattr(client, "shared_wait") else nullcontext():
            lists, reads = run_graph_endpoints(self.name, client, specs, top=top, log_event=log_event)
        values: list[dict[str, Any]] = []
        for name, plan_id in targets.items():
            read = lists[name]
            rules = read.get("value")
            values.append({
                "planId": plan_id,
                "rules": [_kept(rule, _RULE_FIELDS) for rule in rules] if isinstance(rules, list) else [],
                **{key: read[key] for key in ("collection_truncated", "truncation_reason", "bounded_sample", "error_class") if read.get(key)},
            })
        failed = [row for row in reads if row["status"] == "failed"]
        cut = [row for row in reads if row["status"] == "partial"]
        first = next(iter([*failed, *cut]), {})
        omitted = 0 if sampling() else len(plan_ids) - len(targets)
        section: dict[str, Any] = {"value": values}
        if cut or omitted:
            section.update(
                collection_truncated=True, truncation_reason=REASON_FANOUT_LIMIT if omitted else cut[0]["truncation_reason"])
        if failed:
            section.update(status="partial", failed_operation_count=len(failed))
            if len(failed) == len(reads):
                section.update(status="failed", error=failed[0]["error"], error_class=failed[0]["error_class"])
        payload[PLAN_RULES] = section
        coverage: list[dict[str, Any]] = [{
            "collector": self.name,
            "type": "graph",
            "name": PLAN_RULES,
            "endpoint": graph_url(PLAN_RULES_ENDPOINT, "beta"),
            "api_version": "beta",
            "status": "ok" if not first else "failed" if len(failed) == len(reads) else "partial",
            "item_count": sum(len(row["rules"]) for row in values),
            "duration_ms": round((time.perf_counter() - started) * 1000, 2),
            "error_class": first.get("error_class"),
            "error": first.get("error"),
            **({"truncation_reason": cut[0]["truncation_reason"]} if cut and not failed else {}),
        }]
        if omitted:
            coverage.append(fanout_gap_row(
                self.name, f"{PLAN_RULES}Fanout", total=len(plan_ids), expanded=len(targets), limit=limit,
                scope="Conditional Access policy plan rules"))
        mark_section_scoped(coverage)
        return coverage
