"""M18-T03a: wrong-shaped JSON found by the fuzz harnesses never raises and never reads as clean.

Each case is the minimised crashing shape as a literal fixture (no fuzz dependency). A record that cannot be read is
skipped or read as unknown for the unit it affects; none confirms met or not_met on data it could not read.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from auditex.google_workspace.normalize import build_google_normalized_snapshot

AS_OF = datetime(2026, 12, 1, tzinfo=UTC)


def _google(payloads: dict[str, Any]) -> dict[str, Any]:
    return build_google_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payloads, as_of=AS_OF)


# ---- Google: Reports activity with an events value that is not a list (google normalize.py event_names) -------


def test_google_activity_with_a_non_list_events_value_is_skipped_not_raised() -> None:
    payloads = {
        "google_reports": {
            "loginActivities": {
                "value": [
                    {"id": {"uniqueQualifier": "1"}, "events": 7.5},
                    {"id": {"uniqueQualifier": "2"}, "events": {"name": "suspicious_login"}},
                    {"id": {"uniqueQualifier": "3"}, "events": "suspicious_login"},
                    {"id": {"uniqueQualifier": "4"}, "events": [{"name": "login_success"}, 3, None]},
                ]
            }
        }
    }

    snapshot = _google(payloads)

    records = snapshot["google_activity_events"]["records"]
    assert [record["id"] for record in records] == ["4"]
    assert records[0]["event_names"] == ["login_success"]
    assert records[0]["events"] == [{"name": "login_success"}]


def test_google_reports_that_are_not_a_mapping_read_as_no_activity() -> None:
    snapshot = _google({"google_reports": [{"events": []}]})

    assert "google_activity_events" not in snapshot


# ---- Google: a policy of an unrecognised setting in the 2-step list (normalize.py _two_step_records) ------------


def test_google_two_step_list_with_an_unrecognised_policy_gives_no_record_and_unknown_status() -> None:
    payloads = {"google_policies": {"twoStepVerificationPolicies": {"value": [{"setting": {"type": "unrecognised"}}]}}}

    snapshot = _google(payloads)

    assert "google_two_step_policies" not in snapshot
    assert snapshot["snapshot"]["two_step_policy_status"] == "unknown"


def test_google_two_step_list_with_a_policy_that_has_no_query_gives_no_record_and_unknown_status() -> None:
    payloads = {
        "google_policies": {
            "twoStepVerificationPolicies": {
                "value": [
                    {"setting": {"type": "unrecognised"}, "policyQuery": {"orgUnit": "orgUnits/root"}},
                    {"type": "ADMIN", "setting": {"type": "settings/security.two_step_verification_enforcement", "value": {}}},
                ]
            }
        }
    }

    snapshot = _google(payloads)

    assert "google_two_step_policies" not in snapshot
    assert snapshot["snapshot"]["two_step_policy_status"] == "unknown"