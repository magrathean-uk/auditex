"""Operator-facing coverage and data handling for the wave 2 mail and OAuth signals."""
from pathlib import Path

from azure_tenant_audit import data_minimisation

ROOT = Path(__file__).resolve().parents[1]


def test_api_catalogue_describes_the_bounded_token_authorise_read():
    catalogue = (ROOT / "docs/reference/api-call-catalog.md").read_text()
    [row] = [line for line in catalogue.splitlines() if line.startswith("| `google_token_authorize_events` |")]
    assert "/applications/token?eventName=authorize" in row
    assert "kind,nextPageToken,items(id(time),events(name,parameters(name,value,multiValue)),actor(profileId))" in row
    assert "20,000 activities" in row
    assert "`--breach-window-days` plus one hour" in row
    assert "`admin.reports.audit.readonly`" in row


def test_breach_guide_and_minimiser_describe_signal_limits():
    guide = (ROOT / "docs/guides/breach-sweep.md").read_text().lower()
    for limit in ("hidden through mapi", "keyword-only", "catch-all", "positive sender", "lower bound"):
        assert limit in guide
    assert "``criteria.query`` is requested" in data_minimisation.__doc__
    assert "discarded after classification" in data_minimisation.__doc__
