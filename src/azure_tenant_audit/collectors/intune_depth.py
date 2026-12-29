from __future__ import annotations

import time
from collections import Counter
from typing import Any

from ..collection_gaps import (
    FANOUT_OBJECT_LIMIT,
    REASON_INPUT_LIMITED,
    TRUNCATION_ERROR_CLASS,
    fanout_gap_row,
    section_total,
)
from ..data_minimisation import minimise_device_configurations, minimising_chunk_writer
from ..endpoint_posture import UPDATE_RING_FIELDS, is_update_ring, project
from ..graph import GraphClient
from ._endpoint_reads import (
    STATUS_OK,
    EndpointInput,
    ObjectRead,
    assignment_fanout,
    collector_partial,
    input_rows,
    list_coverage_row,
    mark_section_scoped,
    read_endpoints,
    scoped_gap_message,
)
from .base import (
    Collector,
    CollectorResult,
    run_graph_endpoints,
)

# deviceManagementScripts returns ``scriptContent`` (the base64 script body) unless
# $select excludes it. Script bodies are file content and must never be collected,
# so this select list is fixed and must not include scriptContent.
DEVICE_MANAGEMENT_SCRIPT_SELECT = (
    "id,displayName,description,runAsAccount,enforceSignatureCheck,fileName,"
    "createdDateTime,lastModifiedDateTime"
)


# Windows quality and feature update profiles exist only on the Graph beta API; v1.0 returns 404 for both.
# Update rings are ordinary deviceConfigurations of the windowsUpdateForBusinessConfiguration type, so they
# are taken from the deviceConfigurations list already read (no further call), and only their assignments
# are read one ring at a time.
_UPDATE_PROFILES = (
    ("windowsQualityUpdateProfiles", "windowsQualityUpdateProfileAssignments", "quality_update_profiles"),
    ("windowsFeatureUpdateProfiles", "windowsFeatureUpdateProfileAssignments", "feature_update_profiles"),
)
_UPDATE_PROFILE_LISTS = frozenset(list_name for list_name, _assignments, _scope in _UPDATE_PROFILES)
# The per-policy assignment reads of the first device configuration profiles (and the fan-out gap past them) belong to the
# unassigned-policy rule alone: a tenant with more than ten profiles must not lose its update ring rules over them.
_POLICY_ASSIGNMENT_SECTIONS = frozenset({"deviceConfigurationAssignments", "deviceConfigurationAssignmentsFanout"})


class IntuneDepthCollector(Collector):
    name = "intune_depth"
    description = "Deeper Intune policy, script, protection, update ring and update profile inventory, with sampled assignments."
    required_permissions = [
        "DeviceManagementConfiguration.Read.All",
        "DeviceManagementApps.Read.All",
        "DeviceManagementScripts.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        top = context.get("top")
        page_size = context.get("page_size")
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            {
                "deviceConfigurations": {
                    "endpoint": "/deviceManagement/deviceConfigurations",
                    "params": {},
                },
                # groupPolicyConfigurations and deviceManagementScripts exist only on
                # the Graph beta API; v1.0 returns 404 for both.
                "groupPolicyConfigurations": {
                    "endpoint": "/deviceManagement/groupPolicyConfigurations",
                    "api_version": "beta",
                    "params": {},
                },
                "deviceManagementScripts": {
                    "endpoint": "/deviceManagement/deviceManagementScripts",
                    "api_version": "beta",
                    "params": {"$select": DEVICE_MANAGEMENT_SCRIPT_SELECT},
                },
                "androidManagedAppProtections": {
                    "endpoint": "/deviceAppManagement/androidManagedAppProtections",
                    "params": {},
                },
                "iosManagedAppProtections": {
                    "endpoint": "/deviceAppManagement/iosManagedAppProtections",
                    "params": {},
                },
                "windowsQualityUpdateProfiles": {
                    "endpoint": "/deviceManagement/windowsQualityUpdateProfiles",
                    "api_version": "beta",
                    "params": {},
                },
                "windowsFeatureUpdateProfiles": {
                    "endpoint": "/deviceManagement/windowsFeatureUpdateProfiles",
                    "api_version": "beta",
                    "params": {},
                },
            },
            top=top,
            page_size=page_size,
            chunk_writer=minimising_chunk_writer(context.get("chunk_writer"), "deviceConfigurations"),
            log_event=context.get("audit_logger"),
        )

        # Custom-profile `payload` (base64 .mobileconfig) is discarded after receipt (G10).
        if "deviceConfigurations" in payload:
            payload["deviceConfigurations"] = minimise_device_configurations(payload["deviceConfigurations"])
        configuration_rows = payload.get("deviceConfigurations", {}).get("value", [])
        if not isinstance(configuration_rows, list):
            configuration_rows = []
        policies = [
            policy for policy in configuration_rows[:FANOUT_OBJECT_LIMIT] if isinstance(policy.get("id"), str) and policy["id"]
        ]
        endpoints = [f"/deviceManagement/deviceConfigurations/{policy['id']}/assignments" for policy in policies]
        assignment_rows: list[dict[str, Any]] = []
        failures: list[ObjectRead] = []
        started = time.perf_counter()
        results = read_endpoints(client, endpoints, rows=True)
        endpoint_counts = Counter(endpoints)
        completed_reads = {
            endpoint: result
            for endpoint, result in zip(endpoints, results, strict=True)
            if endpoint_counts[endpoint] == 1 and result.status == STATUS_OK and result.rows is not None
        }
        for policy, endpoint, result in zip(policies, endpoints, results, strict=True):
            if result.rows is not None:
                entry = {"policyId": policy["id"], "displayName": policy.get("displayName"), "assignments": result.rows}
                if result.later_page_failed:
                    entry["collection_truncated"] = True
                assignment_rows.append(entry)
            if result.status != STATUS_OK:
                failures.append(result)
            coverage.append(
                list_coverage_row(
                    self.name, "deviceConfigurationAssignments", endpoint, result, started, policy_id=policy["id"]
                )
            )

        configuration_total = section_total(payload.get("deviceConfigurations"), configuration_rows)
        if configuration_total > FANOUT_OBJECT_LIMIT:
            # The unassigned-policy finding reads these assignments, so the remaining policies are a gap.
            coverage.append(
                fanout_gap_row(
                    self.name,
                    "deviceConfigurationAssignmentsFanout",
                    total=configuration_total,
                    expanded=FANOUT_OBJECT_LIMIT,
                    scope="Device configuration assignments",
                )
            )
        assignments: dict[str, Any] = {"value": assignment_rows}
        if failures:
            # The section says it too: a replay has no coverage rows, and an unread list is not "nothing is assigned".
            assignments.update(status="partial", failed_operation_count=len(failures))
            if not assignment_rows:
                assignments.update(status="failed", error=failures[0].error, error_class=failures[0].error_class)
        payload["deviceConfigurationAssignments"] = assignments
        # The beta update profile lists and everything derived from the update rings are evidence of their own:
        # a failed or cut one stays in its section (the update rules and the summary read it) and does not make
        # the rest of the collector, such as the unassigned-policy rule, not assessed. The converse holds for the
        # policy assignment reads: they feed the unassigned-policy rule only, which reports their gap itself.
        mark_section_scoped(
            [row for row in coverage if row.get("name") in _UPDATE_PROFILE_LISTS | _POLICY_ASSIGNMENT_SECTIONS]
        )
        run_dir = context.get("run_dir")
        configurations = input_rows(payload.get("deviceConfigurations"), run_dir)
        coverage.extend(self._update_management(client, run_dir, payload, configurations, completed_reads))
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = collector_partial(coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="Intune depth collector partially completed" if partial else scoped_gap_message("Intune depth collector", coverage),
            coverage=coverage,
        )

    def _update_management(
        self,
        client: GraphClient,
        run_dir: Any,
        payload: dict[str, Any],
        configurations: EndpointInput,
        completed_reads: dict[str, ObjectRead],
    ) -> list[dict[str, Any]]:
        """Windows Update for Business rings and update profiles, each with its assignments."""
        coverage: list[dict[str, Any]] = []
        rows, issues, failed, cut = configurations
        rings = [project(row, UPDATE_RING_FIELDS) for row in rows if is_update_ring(row)]
        if failed or issues:
            payload["windowsUpdateRings"] = {
                "error": "The device configuration list could not be read in full, so update rings were not identified.",
                "error_class": "incomplete_evidence",
            }
        else:
            payload["windowsUpdateRings"] = {"value": rings, "collection_truncated": cut}
            if cut:
                payload["windowsUpdateRings"]["truncation_reason"] = REASON_INPUT_LIMITED
        incomplete = bool(failed or issues)
        coverage.append(
            {
                "section_scoped": True,
                "collector": self.name,
                "type": "derived",
                "name": "windowsUpdateRings",
                "status": "partial" if cut or incomplete else "ok",
                "item_count": len(rings),
                "error_class": "incomplete_evidence" if incomplete else TRUNCATION_ERROR_CLASS if cut else None,
                "error": (
                    "Update rings come from the device configuration list, which was not read in full."
                    if incomplete or cut
                    else None
                ),
                # The section carries ``collection_truncated`` (normalization lists the gap from it); a row that
                # flagged it would have to be named in the manifest's coverage gaps.
                **({"truncation_reason": REASON_INPUT_LIMITED} if cut and not incomplete else {}),
            }
        )
        section, rows_coverage = assignment_fanout(
            collector=self.name,
            client=client,
            name="windowsUpdateRingAssignments",
            inputs=configurations,
            endpoint_for=lambda policy_id: f"/deviceManagement/deviceConfigurations/{policy_id}/assignments",
            endpoint_template="/deviceManagement/deviceConfigurations/{id}/assignments",
            scope="windows_update_rings",
            rows_filter=is_update_ring,
            # Partial reads are recorded by each section under its own policy.
            completed_reads=completed_reads,
        )
        payload["windowsUpdateRingAssignments"] = section
        coverage.extend(rows_coverage)
        for list_name, assignments_name, scope in _UPDATE_PROFILES:
            section, rows_coverage = assignment_fanout(
                collector=self.name,
                client=client,
                name=assignments_name,
                inputs=input_rows(payload.get(list_name), run_dir),
                endpoint_for=lambda profile_id, path=list_name: f"/deviceManagement/{path}/{profile_id}/assignments",
                endpoint_template=f"/deviceManagement/{list_name}/{{id}}/assignments",
                scope=scope,
                api_version="beta",
            )
            payload[assignments_name] = section
            coverage.extend(rows_coverage)
        return coverage
