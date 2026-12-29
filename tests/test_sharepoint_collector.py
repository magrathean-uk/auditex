from __future__ import annotations

from typing import Any

import pytest

from azure_tenant_audit.collectors.base import Collector
from azure_tenant_audit.collectors.onedrive_posture import OneDrivePostureCollector
from azure_tenant_audit.collectors.sharepoint import SharePointCollector
from azure_tenant_audit.collectors.sharepoint_access import SharePointAccessCollector
from azure_tenant_audit.probe import _capability_row_from_coverage


class _SharePointClient:
    def get_json(self, path, params=None, full_url=False):  # noqa: ANN001, ARG002
        if path == "/admin/sharepoint/settings":
            return {"isLoopEnabled": True}
        raise AssertionError(f"unexpected path: {path}")

    def get_all(self, path, params=None):  # noqa: ANN001
        if path == "/sites":
            assert params["$top"] == "100"
            return [{"id": "site-1", "webUrl": "https://contoso.sharepoint.com/sites/site-1"}]
        raise AssertionError(f"unexpected path: {path}")


def test_sharepoint_collector_collects_settings_and_sites() -> None:
    collector = SharePointCollector()
    result = collector.run({"client": _SharePointClient(), "top": 150, "audit_logger": None})

    assert result.status == "ok"
    assert result.payload["sharePointSettings"]["isLoopEnabled"] is True
    assert result.payload["sites"]["value"][0]["id"] == "site-1"


@pytest.mark.parametrize("collector", [SharePointCollector, SharePointAccessCollector, OneDrivePostureCollector])
@pytest.mark.parametrize("settings", [{}, None, [], {"isLoopEnabled": False}])
def test_sharepoint_settings_require_a_nonempty_object(collector: type[Collector], settings: Any) -> None:
    class _Client(_SharePointClient):
        def get_json(self, path: str, params: Any = None, full_url: bool = False) -> Any:  # noqa: ARG002
            assert path == "/admin/sharepoint/settings"
            return settings

    result = collector().run({"client": _Client(), "top": 150})
    row = next(row for row in result.coverage if row["name"] == "sharePointSettings")
    capability = _capability_row_from_coverage(result.name, "app", row)
    if settings:
        assert result.status == "ok"
        assert result.payload["sharePointSettings"]["isLoopEnabled"] is False
        assert (row["status"], capability["status"]) == ("ok", "supported_exact_scope")
    else:
        assert result.status == "partial"
        assert result.payload["sharePointSettings"]["error_class"] == "incomplete_evidence"
        assert (row["status"], capability["status"], capability["error_class"]) == (
            "failed", "blocked", "incomplete_evidence",
        )
    assert [site["id"] for site in result.payload["sites"]["value"]] == ["site-1"]
