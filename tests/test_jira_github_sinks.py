from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def run_dir(tmp_path_factory: pytest.TempPathFactory):
    from azure_tenant_audit.bundle_integrity import verify_bundle_hashes
    from azure_tenant_audit.cli import run_offline

    tmp_path = tmp_path_factory.mktemp("ticket-sinks")
    rc = run_offline(
        REPO_ROOT / "examples" / "sample_audit_bundle" / "sample_result.json",
        tmp_path,
        "contoso",
        "ticket-test",
        auditor_profile="global-reader",
        plane="inventory",
    )
    assert rc == 0
    run = tmp_path / "contoso-ticket-test"

    def contents() -> dict[str, str]:
        return {path.relative_to(run).as_posix(): sha256(path.read_bytes()).hexdigest()
                for path in run.rglob("*") if path.is_file()}

    assert verify_bundle_hashes(run)["status"] == "verified"
    original = contents()
    yield run
    assert contents() == original
    assert verify_bundle_hashes(run)["status"] == "verified"


@pytest.fixture(autouse=True)
def isolated_ticket_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    from auditex import notify

    def unexpected_request(*args: Any, **kwargs: Any) -> None:
        pytest.fail("ticket sink test attempted an unstubbed transport request")

    monkeypatch.setattr(notify.requests.sessions.Session, "request", unexpected_request)


def test_send_notification_jira_dry_run_returns_planned(run_dir: Path) -> None:
    from auditex.notify import send_notification

    result = send_notification(run_dir=str(run_dir), sink="jira", dry_run=True)
    assert result["status"] == "planned"
    assert result["sink"] == "jira"


def test_send_notification_github_dry_run_returns_planned(run_dir: Path) -> None:
    from auditex.notify import send_notification

    result = send_notification(run_dir=str(run_dir), sink="github", dry_run=True)
    assert result["status"] == "planned"
    assert result["sink"] == "github"


def test_send_notification_jira_blocks_without_env(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from auditex.notify import send_notification

    for var in ("AUDITEX_JIRA_BASE_URL", "AUDITEX_JIRA_PROJECT_KEY", "AUDITEX_JIRA_EMAIL", "AUDITEX_JIRA_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    result = send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)
    assert result["status"] == "blocked"
    assert "AUDITEX_JIRA_BASE_URL" in result["reason"]


def test_send_notification_github_blocks_without_env(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from auditex.notify import send_notification

    for var in ("AUDITEX_GITHUB_TOKEN", "AUDITEX_GITHUB_REPO"):
        monkeypatch.delenv(var, raising=False)
    result = send_notification(run_dir=str(run_dir), sink="github", dry_run=False)
    assert result["status"] == "blocked"
    assert "AUDITEX_GITHUB_TOKEN" in result["reason"] or "AUDITEX_GITHUB_REPO" in result["reason"]


class _FakeJiraSearchResponse:
    """Helper for tests: stub a Jira /search response with a list of issues."""

    def __init__(self, issues: list[dict[str, Any]] | None = None, status_code: int = 200) -> None:
        self.status_code = status_code
        self._issues = issues or []
        self.text = "fake"

    def json(self) -> dict[str, Any]:
        return {"issues": self._issues}


def _jira_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDITEX_JIRA_BASE_URL", "https://example.atlassian.net")
    monkeypatch.setenv("AUDITEX_JIRA_PROJECT_KEY", "AUDIT")
    monkeypatch.setenv("AUDITEX_JIRA_EMAIL", "bot@example.com")
    monkeypatch.setenv("AUDITEX_JIRA_API_TOKEN", "token-123")


def test_send_notification_jira_posts_issue(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import auditex.notify as notify_module

    _jira_env(monkeypatch)
    calls: list[tuple[str, str, dict[str, Any]]] = []

    class _FakePost:
        status_code = 201
        text = '{"key": "AUDIT-99"}'

        def json(self) -> dict[str, Any]:
            return {"key": "AUDIT-99"}

    def _fake_post(url: str, json: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, auth: Any = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        calls.append(("POST", url, {"json": json, "auth": auth}))
        return _FakePost()

    def _fake_get(url: str, params: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, auth: Any = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        # Search returns no existing issues — exercise the create path.
        calls.append(("GET", url, {"params": params, "auth": auth}))
        return _FakeJiraSearchResponse(issues=[])

    monkeypatch.setattr(notify_module.requests, "post", _fake_post)
    monkeypatch.setattr(notify_module.requests, "get", _fake_get)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)

    assert result["status"] == "sent"
    assert result["http_status"] == 201
    assert result["issue_key"] == "AUDIT-99"
    assert [(method, url) for method, url, _ in calls] == [
        ("GET", "https://example.atlassian.net/rest/api/3/search/jql"),
        ("POST", "https://example.atlassian.net/rest/api/3/issue"),
    ]
    search, created = [details for _, _, details in calls]
    label = f"auditex-fp-{result['fingerprint']}"
    assert search["params"]["jql"] == f'project = "AUDIT" AND labels = "{label}"'
    fields = created["json"]["fields"]
    assert fields["project"] == {"key": "AUDIT"} and fields["labels"] == ["auditex", label]
    assert search["auth"] == created["auth"] == ("bot@example.com", "token-123")


def test_send_notification_jira_skips_create_when_existing_issue_found(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1: a re-run against the same bundle must hit the dedup path."""
    import auditex.notify as notify_module

    _jira_env(monkeypatch)
    captured: dict[str, Any] = {}

    def _fake_get(url: str, params: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, auth: Any = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        captured.setdefault("get_calls", []).append({"url": url, "params": params})
        return _FakeJiraSearchResponse(issues=[{"key": "AUDIT-42", "fields": {"summary": "old"}}])

    def _fail_post(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("requests.post must not be called when dedup hits")

    monkeypatch.setattr(notify_module.requests, "get", _fake_get)
    monkeypatch.setattr(notify_module.requests, "post", _fail_post)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)

    assert result["status"] == "deduped"
    assert result["sink"] == "jira"
    assert result["issue_key"] == "AUDIT-42"
    assert result.get("fingerprint")
    assert captured["get_calls"], "search must have been issued"


def test_send_notification_jira_falls_through_when_search_errors(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail-open: a Jira search outage must not silently drop the
    notification — the create path runs anyway."""
    import auditex.notify as notify_module

    _jira_env(monkeypatch)
    captured: dict[str, Any] = {}

    def _broken_get(*args: Any, **kwargs: Any) -> Any:
        raise notify_module.requests.ConnectionError("simulated outage")

    class _FakePost:
        status_code = 201
        text = '{"key": "AUDIT-101"}'

        def json(self) -> dict[str, Any]:
            return {"key": "AUDIT-101"}

    def _fake_post(url: str, json: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, auth: Any = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        captured["url"] = url
        return _FakePost()

    monkeypatch.setattr(notify_module.requests, "get", _broken_get)
    monkeypatch.setattr(notify_module.requests, "post", _fake_post)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)

    assert result["status"] == "sent"
    assert result["issue_key"] == "AUDIT-101"


def test_send_notification_jira_fingerprint_is_stable_across_renders(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fingerprint must be byte-stable across two notify invocations
    against the same run-dir — otherwise dedup never fires."""
    import auditex.notify as notify_module

    _jira_env(monkeypatch)

    fingerprints: list[str] = []
    issue_counter = {"n": 0}

    def _fake_get(*args: Any, **kwargs: Any) -> Any:
        return _FakeJiraSearchResponse(issues=[])

    class _FakePost:
        def __init__(self) -> None:
            issue_counter["n"] += 1
            self.status_code = 201
            self.text = ""

        def json(self) -> dict[str, Any]:
            return {"key": f"AUDIT-{issue_counter['n']}"}

    def _fake_post(*args: Any, **kwargs: Any) -> Any:
        return _FakePost()

    monkeypatch.setattr(notify_module.requests, "get", _fake_get)
    monkeypatch.setattr(notify_module.requests, "post", _fake_post)

    for _ in range(2):
        result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)
        fingerprints.append(result["fingerprint"])

    assert fingerprints[0] == fingerprints[1]
    assert len(fingerprints[0]) == 16  # 16-char hex prefix


class _FakeGithubSearchResponse:
    """Helper for tests: stub a GitHub /search/issues response."""

    def __init__(self, items: list[dict[str, Any]] | None = None, status_code: int = 200) -> None:
        self.status_code = status_code
        self._items = items or []
        self.text = "fake"

    def json(self) -> dict[str, Any]:
        return {"items": self._items}


def _github_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDITEX_GITHUB_TOKEN", "ghp_token")
    monkeypatch.setenv("AUDITEX_GITHUB_REPO", "magrathean-uk/auditex")
    monkeypatch.delenv("AUDITEX_GITHUB_API_ROOT", raising=False)


def test_send_notification_github_posts_issue(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import auditex.notify as notify_module

    _github_env(monkeypatch)
    calls: list[tuple[str, str, dict[str, Any]]] = []

    class _FakePost:
        status_code = 201
        text = '{"number": 42, "html_url": "https://github.com/x/y/issues/42"}'

        def json(self) -> dict[str, Any]:
            return {"number": 42, "html_url": "https://github.com/x/y/issues/42"}

    def _fake_post(url: str, json: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        calls.append(("POST", url, {"json": json, "headers": headers}))
        return _FakePost()

    def _fake_get(url: str, params: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        calls.append(("GET", url, {"params": params, "headers": headers}))
        return _FakeGithubSearchResponse(items=[])

    monkeypatch.setattr(notify_module.requests, "post", _fake_post)
    monkeypatch.setattr(notify_module.requests, "get", _fake_get)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)

    assert result["status"] == "sent"
    assert result["http_status"] == 201
    assert result["issue_number"] == 42
    assert [(method, url) for method, url, _ in calls] == [
        ("GET", "https://api.github.com/search/issues"),
        ("POST", "https://api.github.com/repos/magrathean-uk/auditex/issues"),
    ]
    search, created = [details for _, _, details in calls]
    token = f"fp:{result['fingerprint']}"
    assert search["params"]["q"] == f'repo:magrathean-uk/auditex is:issue is:open in:title "{token}"'
    assert created["json"]["title"].endswith(f" ({token})")
    assert search["headers"]["Authorization"] == created["headers"]["Authorization"] == "Bearer ghp_token"


@pytest.mark.parametrize("api_root,version", [
    (None, "2026-03-10"),
    ("https://api.example.ghe.com", "2026-03-10"),
    ("https://github.example.com/api/v3", "2022-11-28"),
    ("https://api.github.com.example.com", "2022-11-28"),
])
def test_github_requests_ask_for_an_api_version_that_the_server_knows(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, api_root: str | None, version: str
) -> None:
    import auditex.notify as notify_module

    _github_env(monkeypatch)
    if api_root is None:
        monkeypatch.delenv("AUDITEX_GITHUB_API_ROOT", raising=False)
    else:
        monkeypatch.setenv("AUDITEX_GITHUB_API_ROOT", api_root)
    asked: list[str] = []

    class _Created:
        status_code = 201
        text = '{"number": 42}'

        def json(self) -> dict[str, Any]:
            return {"number": 42}

    def _get(_url: str, headers: dict[str, Any], **_kwargs: Any) -> Any:
        asked.append(headers["X-GitHub-Api-Version"])
        return _FakeGithubSearchResponse(items=[])

    def _post(_url: str, headers: dict[str, Any], **_kwargs: Any) -> Any:
        asked.append(headers["X-GitHub-Api-Version"])
        return _Created()

    monkeypatch.setattr(notify_module.requests, "get", _get)
    monkeypatch.setattr(notify_module.requests, "post", _post)

    assert notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)["status"] == "sent"
    assert asked == [version, version]


def test_send_notification_github_comments_when_existing_issue_found(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E2: a re-run against the same bundle must comment on the existing
    issue rather than create a second one."""
    import auditex.notify as notify_module

    _github_env(monkeypatch)
    calls: list[tuple[str, str, dict[str, Any]]] = []

    def _fake_get(url: str, params: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        calls.append(("GET", url, {"params": params}))
        return _FakeGithubSearchResponse(
            items=[{"number": 7, "html_url": "https://github.com/x/y/issues/7"}]
        )

    class _FakeCommentPost:
        status_code = 201
        text = '{"id": 999}'

        def json(self) -> dict[str, Any]:
            return {"id": 999}

    def _fake_post(url: str, json: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        calls.append(("POST", url, {"json": json}))
        return _FakeCommentPost()

    monkeypatch.setattr(notify_module.requests, "get", _fake_get)
    monkeypatch.setattr(notify_module.requests, "post", _fake_post)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)

    assert result["status"] == "commented"
    assert result["issue_number"] == 7
    assert result["issue_url"] == "https://github.com/x/y/issues/7"
    assert [(method, url) for method, url, _ in calls] == [
        ("GET", "https://api.github.com/search/issues"),
        ("POST", "https://api.github.com/repos/magrathean-uk/auditex/issues/7/comments"),
    ]
    search, comment = [details for _, _, details in calls]
    assert search["params"]["q"] == f'repo:magrathean-uk/auditex is:issue is:open in:title "fp:{result["fingerprint"]}"'
    assert set(comment["json"]) == {"body"}
    assert f'"run_fingerprint": "{result["fingerprint"]}"' in comment["json"]["body"]


def test_send_notification_github_falls_through_when_search_errors(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail-open: a GitHub search outage must not silently drop the
    notification — the create path runs anyway."""
    import auditex.notify as notify_module

    _github_env(monkeypatch)
    captured: dict[str, Any] = {}

    def _broken_get(*args: Any, **kwargs: Any) -> Any:
        raise notify_module.requests.ConnectionError("simulated outage")

    class _FakePost:
        status_code = 201
        text = '{"number": 11, "html_url": "https://github.com/x/y/issues/11"}'

        def json(self) -> dict[str, Any]:
            return {"number": 11, "html_url": "https://github.com/x/y/issues/11"}

    def _fake_post(url: str, json: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None, **_kwargs):  # noqa: ANN001
        captured["url"] = url
        return _FakePost()

    monkeypatch.setattr(notify_module.requests, "get", _broken_get)
    monkeypatch.setattr(notify_module.requests, "post", _fake_post)

    result = notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)

    assert result["status"] == "sent"
    assert result["issue_number"] == 11


def test_send_notification_github_fingerprint_aligns_with_jira(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Jira and GitHub sinks must emit the same fingerprint for the
    same run_dir — operators correlating the two sinks rely on it."""
    import auditex.notify as notify_module

    _github_env(monkeypatch)
    _jira_env(monkeypatch)

    def _empty_search(*args: Any, **kwargs: Any) -> Any:
        # Both sinks search; both find nothing; both create.
        if "search/issues" in args[0]:  # GitHub
            return _FakeGithubSearchResponse(items=[])
        return _FakeJiraSearchResponse(issues=[])

    class _FakeCreate:
        status_code = 201
        text = '{"number": 1, "key": "AUDIT-1", "html_url": "https://example/1"}'

        def json(self) -> dict[str, Any]:
            return {"number": 1, "key": "AUDIT-1", "html_url": "https://example/1"}

    def _fake_post(*args: Any, **kwargs: Any) -> Any:
        return _FakeCreate()

    monkeypatch.setattr(notify_module.requests, "get", _empty_search)
    monkeypatch.setattr(notify_module.requests, "post", _fake_post)

    jira_result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)
    github_result = notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)
    assert jira_result["fingerprint"] == github_result["fingerprint"]


def test_review_r161_fingerprint_ignores_how_the_run_dir_is_spelt(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from auditex.notify import send_notification

    absolute = send_notification(run_dir=str(run_dir), sink="jira", dry_run=True)["payload"]["run_fingerprint"]
    monkeypatch.chdir(run_dir.parent)
    for spelling in (f"./{run_dir.name}", f"{run_dir.name}/", f"./{run_dir.name}/../{run_dir.name}"):
        assert send_notification(run_dir=spelling, sink="jira", dry_run=True)["payload"]["run_fingerprint"] == absolute


def _created_after_search(monkeypatch: pytest.MonkeyPatch, search_status: int) -> tuple[dict[str, Any], Any]:
    import auditex.notify as notify_module

    captured: dict[str, Any] = {"get_calls": []}

    class _FakePost:
        status_code = 201
        text = '{"key": "AUDIT-7", "number": 7}'

        def json(self) -> dict[str, Any]:
            return {"key": "AUDIT-7", "number": 7, "html_url": "https://example.invalid/7"}

    def _fake_get(url: str, params: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        captured["get_calls"].append({"url": url, "params": params})
        return _FakeJiraSearchResponse(issues=[], status_code=search_status)

    monkeypatch.setattr(notify_module.requests, "get", _fake_get)
    monkeypatch.setattr(notify_module.requests, "post", lambda *args, **kwargs: _FakePost())
    return captured, notify_module


def test_review_r161_jira_dedup_uses_the_search_jql_endpoint(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _jira_env(monkeypatch)
    captured, notify_module = _created_after_search(monkeypatch, 200)
    result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)
    assert captured["get_calls"][0]["url"] == "https://example.atlassian.net/rest/api/3/search/jql"
    assert result["status"] == "sent"
    assert result.get("dedup") == "checked"


def test_review_r161_jira_failed_dedup_search_is_visible(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _jira_env(monkeypatch)
    _, notify_module = _created_after_search(monkeypatch, 410)
    result = notify_module.send_notification(run_dir=str(run_dir), sink="jira", dry_run=False)
    assert result["status"] == "sent"
    assert result["dedup"] == "skipped"
    assert result["dedup_http_status"] == 410


def test_review_r161_github_dedup_searches_open_issues_only(run_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _github_env(monkeypatch)
    captured, notify_module = _created_after_search(monkeypatch, 200)
    notify_module.send_notification(run_dir=str(run_dir), sink="github", dry_run=False)
    assert "is:open" in captured["get_calls"][0]["params"]["q"]


@pytest.mark.parametrize(("sink", "existing"), [("jira", False), ("github", False), ("github", True)])
def test_a_reply_that_names_no_ticket_is_not_reported_as_sent(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, sink: str, existing: bool
) -> None:
    """A gateway or a sign-in page can answer 200 without anything being created."""
    import auditex.notify as notify_module

    _jira_env(monkeypatch)
    _github_env(monkeypatch)

    class _Page:
        status_code = 200
        text = "<html>Sign in</html>"

        def json(self) -> dict[str, Any]:
            raise ValueError("not JSON")

    items = [{"number": 7, "html_url": "https://github.com/x/y/issues/7"}] if existing else []
    monkeypatch.setattr(notify_module.requests, "get", lambda *_a, **_k: _FakeGithubSearchResponse(items=items))
    monkeypatch.setattr(notify_module.requests, "post", lambda *_a, **_k: _Page())
    result = notify_module.send_notification(run_dir=str(run_dir), sink=sink, dry_run=False)
    assert result["status"] == "failed" and result["http_status"] == 200
    assert "does not name" in result["reason"]


def _long_payload(rows: int, **extra: Any) -> dict[str, Any]:
    text = "Synthetic impact and remediation text for one open finding. " * 9
    plan = [{"id": f"finding-{index}", "title": f"Finding {index}", "impact": text} for index in range(rows)]
    return {"tenant_name": "acme", "overall_status": "partial", "finding_count": rows, "open_count": rows,
            "blocker_count": 0, "coverage_gap_count": 0, "coverage_gaps": [], "action_plan": plan, **extra}


def _ticket_text(monkeypatch: pytest.MonkeyPatch, sink: str, payload: dict[str, Any]) -> tuple[str, str | None, int]:
    """The summary, the embedded JSON and the length of the ticket text a sink posts."""
    import auditex.notify as notify_module

    _jira_env(monkeypatch)
    _github_env(monkeypatch)
    sent: list[dict[str, Any]] = []

    class _Created:
        status_code = 201
        text = "{}"

        def json(self) -> dict[str, Any]:
            return {"key": "AUDIT-1", "number": 1}

    monkeypatch.setattr(notify_module.requests, "get", lambda *_a, **_k: _FakeGithubSearchResponse(items=[]))
    monkeypatch.setattr(notify_module.requests, "post", lambda _url, json=None, **_k: sent.append(json) or _Created())
    if sink == "github":
        assert notify_module._send_github(payload)["status"] == "sent"
        text = sent[0]["body"]
        summary, _, rest = text.partition("\n\n```json\n")
        return summary, rest.removesuffix("\n```") or None, len(text)
    assert notify_module._send_jira(payload)["status"] == "sent"
    blocks = [block["content"][0]["text"] for block in sent[0]["fields"]["description"]["content"]]
    return blocks[0], blocks[1] if len(blocks) > 1 else None, sum(map(len, blocks))


@pytest.mark.parametrize(("sink", "limit"), [("jira", 32_767), ("github", 65_536)])
def test_a_long_action_plan_is_cut_to_what_a_ticket_holds_and_says_so(
    monkeypatch: pytest.MonkeyPatch, sink: str, limit: int
) -> None:
    import json

    summary, whole, _ = _ticket_text(monkeypatch, sink, _long_payload(3))
    assert whole is not None and len(json.loads(whole)["action_plan"]) == 3 and "holds" not in summary

    summary, cut, length = _ticket_text(monkeypatch, sink, _long_payload(150))
    assert cut is not None and limit * 0.8 < length <= limit
    kept = json.loads(cut)
    assert kept["action_plan"][0]["id"] == "finding-0"
    assert len(kept["action_plan"]) + kept["action_plan_rows_left_out"] == 150
    assert f"holds {len(kept['action_plan'])} of 150 action-plan rows" in summary

    gaps = [{"message": "x" * 5_000} for _ in range(30)]
    summary, nothing, length = _ticket_text(monkeypatch, sink, _long_payload(5, coverage_gaps=gaps, coverage_gap_count=30))
    assert nothing is None and "payload is left out" in summary and length <= limit
