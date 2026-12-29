from __future__ import annotations

import json
from email.message import EmailMessage
from pathlib import Path

import pytest

from auditex.notify import send_notification


def _write_run_bundle(run_dir: Path) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run-manifest.json").write_text(
        json.dumps({"tenant_name": "acme", "live_readiness_path": "live-readiness.json"}),
        encoding="utf-8",
    )
    (run_dir / "summary.json").write_text(json.dumps({"collectors": []}), encoding="utf-8")
    (run_dir / "live-readiness.json").write_text(
        json.dumps(
            {
                "trust_level": "partial",
                "trusted_collectors": ["google_directory"],
                "cannot_trust": ["google_reports", "google_gmail_settings"],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "reports").mkdir(exist_ok=True)
    (run_dir / "reports" / "report-pack.json").write_text(
        json.dumps(
            {
                "summary": {
                    "tenant_name": "acme",
                    "overall_status": "partial",
                    "finding_count": 2,
                    "blocker_count": 1,
                    "open_count": 1,
                    "accepted_count": 1,
                    "provider_scorecard": {
                        "platform": "google_workspace",
                        "score": 80,
                        "grade": "usable",
                        "surface_count": 2,
                        "coverage_gap_count": 1,
                    },
                    "coverage_gaps": [
                        {
                            "surface": "mail",
                            "status": "partial",
                            "severity": "medium",
                            "collectors": ["google_gmail_settings"],
                            "error_classes": ["invalid_scope"],
                            "message": "mail coverage is partial; affected collectors: google_gmail_settings",
                        }
                    ],
                },
                "findings": [],
                "action_plan": [{"id": "finding-1", "title": "Fix sharing"}],
                "evidence_paths": [],
            }
        ),
        encoding="utf-8",
    )


def test_send_notification_builds_dry_run_payload(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)

    result = send_notification(run_dir=str(run_dir), sink="teams", dry_run=True)

    assert result["sink"] == "teams"
    assert result["dry_run"] is True
    assert result["payload"]["tenant_name"] == "acme"
    assert result["payload"]["open_count"] == 1
    assert result["payload"]["live_readiness"]["trust_level"] == "partial"
    assert result["payload"]["live_readiness"]["cannot_trust"] == ["google_reports", "google_gmail_settings"]
    assert result["payload"]["provider_scorecard"]["score"] == 80
    assert result["payload"]["coverage_gap_count"] == 1
    assert result["payload"]["coverage_gaps"][0]["error_classes"] == ["invalid_scope"]
    assert result["payload"]["action_plan"][0]["id"] == "finding-1"
    assert "run-manifest.json" in [row["artifact_path"] for row in result["citations"]]
    assert "reports/report-pack.json" in [row["artifact_path"] for row in result["citations"]]
    assert "live-readiness.json" in [row["artifact_path"] for row in result["citations"]]
    assert result["evidence_missing"] == []


@pytest.mark.parametrize(("platform", "probe_mode"), [("m365", "app"), ("google_workspace", "service_account"), ("m365", None)])
def test_notification_previews_and_destinations_identify_access_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], platform: str, probe_mode: str | None,
) -> None:
    from auditex import notify
    from auditex.cli import main
    from auditex.mcp_server import preview_notification

    run = tmp_path / "run"
    run.mkdir()
    manifest = {"platform": platform, "tenant_name": "synthetic", "overall_status": "ok", "coverage_gaps": []}
    if probe_mode:
        manifest["probe_mode"] = probe_mode
    (run / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert main(["notify", "send", str(run), "--sink", "teams"]) == 0
    cli = json.loads(capsys.readouterr().out)["payload"]
    mcp = preview_notification(str(run), sink="teams")["payload"]
    assert cli.get("probe_mode") == mcp.get("probe_mode") == probe_mode
    assert cli.get("scope_notice") == mcp.get("scope_notice")

    sent = []

    class Response:
        status_code = 201
        text = "synthetic"

        def json(self):
            return {"items": [], "issues": [], "number": 7, "key": "AUD-7"}

    class MailRelay:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def ehlo(self):
            pass

        def has_extn(self, name: str) -> bool:
            return name == "STARTTLS"

        def starttls(self, *, context):
            pass

        def send_message(self, message: EmailMessage):
            sent.append({"subject": message["Subject"], "text": message.get_content()})
            return {}

    environment = {
        "AUDITEX_TEAMS_WEBHOOK_URL": "https://hooks.example.test/teams",
        "AUDITEX_SLACK_WEBHOOK_URL": "https://hooks.example.test/slack",
        "AUDITEX_SMTP_HOST": "relay.example.test", "AUDITEX_SMTP_PORT": "25", "AUDITEX_SMTP_TO": "test@example.test",
        "AUDITEX_JIRA_BASE_URL": "https://jira.example.test", "AUDITEX_JIRA_PROJECT_KEY": "AUD",
        "AUDITEX_JIRA_EMAIL": "bot@example.test", "AUDITEX_JIRA_API_TOKEN": "testing-token",
        "AUDITEX_GITHUB_TOKEN": "testing-token", "AUDITEX_GITHUB_REPO": "testing/audit",
    }
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    for key in ("AUDITEX_GITHUB_API_ROOT", "AUDITEX_SMTP_USER", "AUDITEX_SMTP_PASSWORD"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(notify.requests, "get", lambda *_a, **_k: Response())
    monkeypatch.setattr(notify.requests, "post", lambda _url, json=None, **_k: sent.append(json) or Response())
    monkeypatch.setattr(notify.smtplib, "SMTP", lambda *_a, **_k: MailRelay())

    for sink in notify.SINKS:
        assert send_notification(run_dir=str(run), sink=sink, dry_run=False)["status"] == "sent"
    assert len(sent) == len(notify.SINKS)
    if probe_mode:
        assert cli["scope_notice"].startswith("Access check only, no audit result.")
        for payload in sent:
            assert "access check" in str(payload).lower()
            assert "Access check only, no audit result." in str(payload)
    else:
        assert "scope_notice" not in cli
        assert all("access check" not in str(payload).lower() for payload in sent)
        assert [payload["subject"] for payload in sent if "subject" in payload] == ["Auditex report for synthetic"]
        assert any("Auditex audit for" in str(payload) for payload in sent)


@pytest.mark.parametrize(("first", "title"), [({}, "n/a"), ({"id": "first"}, "first"), ({"title": "read coverage"}, "read coverage")])
def test_summary_uses_the_first_action_object_without_looking_past_it(first: dict, title: str) -> None:
    from auditex.notify import _summary_facts

    def plan():
        yield "non-object"
        yield first
        pytest.fail("summary read past the first action object")

    assert _summary_facts({"action_plan": plan()})["action"] == title


def test_send_notification_posts_to_webhook_when_execute_enabled(tmp_path: Path, monkeypatch) -> None:
    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    seen: dict[str, object] = {}

    class _Response:
        status_code = 200
        text = "ok"

    def _fake_post(url, json=None, timeout=None, **_kwargs):  # noqa: ANN001
        seen["url"] = url
        seen["json"] = json
        seen["timeout"] = timeout
        return _Response()

    monkeypatch.setenv("AUDITEX_TEAMS_WEBHOOK_URL", "https://hooks.example.test/teams")
    monkeypatch.setattr("auditex.notify.requests.post", _fake_post)

    result = send_notification(run_dir=str(run_dir), sink="teams", dry_run=False)

    assert result["status"] == "sent"
    assert seen["url"] == "https://hooks.example.test/teams"
    assert seen["json"]["text"]
    assert "Live readiness: partial" in seen["json"]["text"]
    assert "Cannot trust: google\\_reports, google\\_gmail\\_settings" in seen["json"]["text"]
    assert "Scorecard: usable / 80" in seen["json"]["text"]
    assert "Coverage gaps: 1" in seen["json"]["text"]
    assert "mail coverage is partial; affected collectors: google\\_gmail\\_settings" in seen["json"]["text"]


def test_send_notification_falls_back_to_manifest_and_findings(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run-manifest.json").write_text(
        json.dumps({"tenant_name": "acme", "overall_status": "partial", "findings_count": 2, "blocker_count": 1}),
        encoding="utf-8",
    )
    (run_dir / "summary.json").write_text(json.dumps({"collectors": []}), encoding="utf-8")
    (run_dir / "summary.md").write_text("# Audit Summary", encoding="utf-8")
    (run_dir / "findings").mkdir(exist_ok=True)
    (run_dir / "findings" / "findings.json").write_text(
        json.dumps(
            {
                "findings": [
                    {"id": "f1", "status": "open"},
                    {"id": "f2", "status": "accepted_risk"},
                ]
            }
        ),
        encoding="utf-8",
    )

    result = send_notification(run_dir=str(run_dir), sink="teams", dry_run=True)

    assert result["payload"]["tenant_name"] == "acme"
    assert result["payload"]["overall_status"] == "partial"
    assert result["payload"]["finding_count"] == 2
    assert result["payload"]["blocker_count"] == 1
    assert result["payload"]["open_count"] == 1
    assert result["payload"]["accepted_count"] == 1
    assert result["payload"]["report_pack_path"] is None
    assert "reports/report-pack.json" in result["evidence_missing"]
    assert "live-readiness.json" in result["evidence_missing"]


def test_send_notification_webhook_transport_error_does_not_leak_webhook_url(tmp_path: Path, monkeypatch) -> None:
    """R065: a transport failure must not surface the webhook URL (a credential) in the result or a traceback."""
    import requests

    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    secret_url = "https://hooks.slack.example.test/services/T000/B000/SECRETPART"
    teams_url = "https://flow.example.test/workflows/abc/triggers/manual?api-version=1&sig=SIGSECRET"

    def _fake_post(url, json=None, timeout=None, **_kwargs):  # noqa: ANN001
        raise requests.exceptions.ConnectionError(
            f"HTTPSConnectionPool(host='hooks.slack.example.test', port=443): Max retries exceeded with url: {url}"
        )

    monkeypatch.setattr("auditex.notify.requests.post", _fake_post)
    for sink, env_name, url in (
        ("slack", "AUDITEX_SLACK_WEBHOOK_URL", secret_url),
        ("teams", "AUDITEX_TEAMS_WEBHOOK_URL", teams_url),
    ):
        monkeypatch.setenv(env_name, url)
        result = send_notification(run_dir=str(run_dir), sink=sink, dry_run=False)
        dumped = json.dumps(result)
        assert result["status"] == "failed"
        assert result["error_class"] == "ConnectionError"
        assert "SECRETPART" not in dumped
        assert "SIGSECRET" not in dumped
        assert "/services/" not in dumped


def test_notify_cli_webhook_transport_error_prints_no_webhook_url(tmp_path: Path, monkeypatch, capsys) -> None:
    """R065: the CLI path prints a failed result, not a traceback carrying the webhook path."""
    import requests

    from auditex.cli import main

    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    secret_url = "https://hooks.slack.example.test/services/T000/B000/SECRETPART"

    def _fake_post(url, json=None, timeout=None, **_kwargs):  # noqa: ANN001
        raise requests.exceptions.ConnectionError(f"Max retries exceeded with url: {url}")

    monkeypatch.setenv("AUDITEX_SLACK_WEBHOOK_URL", secret_url)
    monkeypatch.setattr("auditex.notify.requests.post", _fake_post)
    exit_code = main(["notify", "send", str(run_dir), "--sink", "slack", "--execute"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "SECRETPART" not in captured.out + captured.err
    assert json.loads(captured.out)["status"] == "failed"


def test_send_notification_smtp_transport_error_returns_failed(tmp_path: Path, monkeypatch) -> None:
    """R065: an SMTP connection failure becomes a failed result instead of an uncaught traceback."""
    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)

    def _refuse(*_args, **_kwargs):  # noqa: ANN002, ANN003
        raise ConnectionRefusedError(61, "Connection refused")

    monkeypatch.setenv("AUDITEX_SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("AUDITEX_SMTP_TO", "ops@example.test")
    monkeypatch.setattr("auditex.notify.smtplib.SMTP", _refuse)
    result = send_notification(run_dir=str(run_dir), sink="smtp", dry_run=False)
    assert result["status"] == "failed"
    assert result["error_class"] == "ConnectionRefusedError"


def test_send_notification_webhook_error_body_echoing_url_is_scrubbed(tmp_path: Path, monkeypatch) -> None:
    """R065 (review): a 4xx body that echoes the webhook path or query does not reach the result."""
    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    secret_url = "https://hooks.slack.example.test/services/T000/B000/SECRETPART?sig=SIGSECRET"

    class _Response:
        status_code = 404
        text = "no_service: POST /services/T000/B000/SECRETPART?sig=SIGSECRET not found"

    monkeypatch.setenv("AUDITEX_SLACK_WEBHOOK_URL", secret_url)
    monkeypatch.setattr("auditex.notify.requests.post", lambda *_a, **_k: _Response())
    result = send_notification(run_dir=str(run_dir), sink="slack", dry_run=False)
    dumped = json.dumps(result)
    assert result["status"] == "failed" and result["http_status"] == 404
    assert "SECRETPART" not in dumped and "SIGSECRET" not in dumped
    assert result["response_text"] == "HTTP 404"


def test_send_notification_webhook_error_reply_keeps_only_a_short_code(tmp_path: Path, monkeypatch) -> None:
    """R065 (review round 2): a failing reply is kept only when it is a short service code; anything else (a
    JSON-escaped echo of the path) becomes a fixed diagnostic."""
    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    monkeypatch.setenv("AUDITEX_SLACK_WEBHOOK_URL", "https://hooks.slack.example.test/services/T000/B000/SECRETPART")
    replies = iter(['{"path": "\\/services\\/T000\\/B000\\/SECRETPART"}', "invalid_token"])

    class _Response:
        status_code = 403

        @property
        def text(self) -> str:
            return next(replies)

    monkeypatch.setattr("auditex.notify.requests.post", lambda *_a, **_k: _Response())
    first = send_notification(run_dir=str(run_dir), sink="slack", dry_run=False)
    assert "SECRETPART" not in json.dumps(first) and first["response_text"] == "HTTP 403"
    second = send_notification(run_dir=str(run_dir), sink="slack", dry_run=False)
    assert second["response_text"] == "invalid_token"


# Dedup search replies (bot review, PR 168) ----------------------------------------------------------------------------

class _SearchReply:
    def __init__(self, body: object) -> None:
        self.status_code = 200
        self._body = body

    def json(self) -> object:
        return self._body


def _search_with(monkeypatch, body: object) -> None:
    import auditex.notify as notify

    monkeypatch.setattr(notify.requests, "get", lambda *args, **kwargs: _SearchReply(body))


def test_jira_dedup_search_reports_a_malformed_first_hit_as_failed(monkeypatch) -> None:
    """A 200 reply whose first hit is not a usable issue is not a clean miss: dedup must show as skipped."""
    from auditex.notify import _SEARCH_FAILED, _jira_search_existing

    for issues in ([None], [{}], [{"key": ""}], [{"key": 7}], [{"key": "not a key"}], [{"key": "SEC-0"}], [{"key": "SEC"}]):
        _search_with(monkeypatch, {"issues": issues})
        assert _jira_search_existing("https://jira.example", "SEC", "label", ("u", "t")) == (None, _SEARCH_FAILED)


def test_jira_dedup_search_keeps_an_empty_result_and_a_real_hit(monkeypatch) -> None:
    from auditex.notify import _jira_search_existing

    for body in ({"issues": []}, {}):
        _search_with(monkeypatch, body)
        assert _jira_search_existing("https://jira.example", "SEC", "label", ("u", "t")) == (None, None)
    _search_with(monkeypatch, {"issues": [{"key": "SEC-12"}]})
    assert _jira_search_existing("https://jira.example", "SEC", "label", ("u", "t")) == ("SEC-12", None)


def test_github_dedup_search_reports_a_malformed_first_hit_as_failed(monkeypatch) -> None:
    from auditex.notify import _SEARCH_FAILED, _github_search_existing_issue

    for items in ([None], ["x"], [{}], [{"number": 0}], [{"number": -1}], [{"number": True}]):
        _search_with(monkeypatch, {"items": items})
        assert _github_search_existing_issue("https://api.github.example", "o/r", "fp", "t") == (None, None, _SEARCH_FAILED)


def test_github_dedup_search_keeps_an_empty_result_and_a_real_hit(monkeypatch) -> None:
    from auditex.notify import _github_search_existing_issue

    for body in ({"items": []}, {}):
        _search_with(monkeypatch, body)
        assert _github_search_existing_issue("https://api.github.example", "o/r", "fp", "t") == (None, None, None)
    _search_with(monkeypatch, {"items": [{"number": 4, "html_url": "https://github.example/o/r/issues/4"}]})
    assert _github_search_existing_issue("https://api.github.example", "o/r", "fp", "t") == (
        4, "https://github.example/o/r/issues/4", None
    )


# #230: short summaries say what the coverage limitation is, in the style of each destination.

def _limited_payload(**extra) -> dict:  # noqa: ANN003
    return {
        "tenant_name": "acme", "overall_status": "partial", "finding_count": 12, "open_count": 4, "blocker_count": 2,
        "coverage_gap_count": 5,
        "coverage_gaps": [{"message": f"surface {i} coverage is partial"} for i in range(5)],
        "action_plan": [{"title": "Fix sharing"}], **extra,
    }


def test_ticket_summary_names_limited_coverage_before_the_action() -> None:
    from auditex.notify import _ticket_summary_plain, _ticket_summary_text

    for text in (_ticket_summary_plain(_limited_payload()), _ticket_summary_text(_limited_payload())):
        assert text.index("partial") < text.index("5") < text.index("Fix sharing")
        assert "LIMITED" in text and "Coverage gaps" in text
        assert "and 2 more not listed here" in text


def test_unrecorded_values_are_not_shown_as_zero_and_a_measured_zero_is() -> None:
    from auditex.notify import _payload_text, _ticket_summary_plain

    empty = {"tenant_name": "acme"}
    plain = _ticket_summary_plain(empty)
    assert "Coverage gaps: not recorded" in plain and "Blockers: not recorded" in plain
    assert "Findings: not recorded (open: not recorded)" in plain and "Status: not recorded" in plain
    assert "Findings: not recorded" in _payload_text(empty, "slack")

    zero = _ticket_summary_plain({"tenant_name": "acme", "overall_status": "ok", "finding_count": 0, "open_count": 0,
                                  "blocker_count": 0, "coverage_gap_count": 0})
    assert "Coverage gaps: 0" in zero and "Findings: 0 (open: 0)" in zero and "LIMITED" not in zero


def test_recorded_date_is_shown_only_when_the_payload_has_one() -> None:
    from auditex.notify import _ticket_summary_plain

    assert "Recorded: 2026-12-01T09:00:00Z" in _ticket_summary_plain(_limited_payload(as_of="2026-12-01T09:00:00Z"))
    assert "Recorded" not in _ticket_summary_plain(_limited_payload())


def test_jira_text_is_plain_prose_and_github_keeps_markdown(monkeypatch) -> None:
    from auditex import notify

    payload = _limited_payload(tenant_name="ac_me*corp")
    monkeypatch.setenv("AUDITEX_JIRA_BASE_URL", "https://jira.example.test")
    monkeypatch.setenv("AUDITEX_JIRA_PROJECT_KEY", "SEC")
    monkeypatch.setenv("AUDITEX_JIRA_EMAIL", "a@example.test")
    monkeypatch.setenv("AUDITEX_JIRA_API_TOKEN", "constructed-token")
    monkeypatch.setattr(notify, "_jira_search_existing", lambda *a, **k: (None, None))
    sent: dict = {}

    class _Response:
        status_code = 201
        text = "{}"

        def json(self):  # noqa: ANN201
            return {"key": "SEC-1"}

    monkeypatch.setattr(notify.requests, "post", lambda url, json=None, **k: sent.update(body=json) or _Response())
    assert notify._send_jira(payload)["status"] == "sent"
    node = sent["body"]["fields"]["description"]["content"][0]["content"][0]["text"]
    assert "**" not in node and "`" not in node and "ac_me*corp" in node and "LIMITED" in node

    markdown = notify._ticket_summary_text(payload)
    assert markdown.startswith("Auditex audit for **ac\\_me\\*corp**.") and "**Status:** partial." in markdown


def test_long_titles_keep_the_outcome_and_the_fingerprint_token() -> None:
    from auditex.notify import _ticket_title

    title = _ticket_title(_limited_payload(tenant_name="T" * 400), " (fp:abc123)")

    assert len(title) < 250
    assert "partial, 5 coverage gaps, 12 findings (fp:abc123)" in title and "…" in title


def test_plain_text_gives_the_same_key_facts_and_marks_truncated_lists() -> None:
    from auditex.notify import _payload_text

    payload = _limited_payload(live_readiness={"trust_level": "partial", "cannot_trust": [f"c{i}" for i in range(8)]})
    text = _payload_text(payload, "slack")

    assert "Coverage: LIMITED" in text and "Coverage gaps: 5" in text
    assert "- and 2 more not listed here" in text and "(and 3 more not listed)" in text


def test_preview_keeps_the_pseudonym_notice_and_planned_state(tmp_path: Path) -> None:
    from auditex.notify import _ticket_summary_plain

    assert "Note: Pseudonyms come from a temporary key." in _ticket_summary_plain(
        _limited_payload(pseudonym_notice="Pseudonyms come from a temporary key."))

    run_dir = tmp_path / "run"
    _write_run_bundle(run_dir)
    result = send_notification(run_dir=str(run_dir), sink="github", dry_run=True)
    assert result["status"] == "planned" and result["dry_run"] is True


def _aborted_run(run_dir: Path, **manifest) -> Path:  # noqa: ANN003
    """What a run leaves when the preflight blocked every collector: no report pack, findings or blockers file."""
    run_dir.mkdir(parents=True)
    row = {"tenant_name": "acme", "overall_status": "partial", "coverage_gaps": [], **manifest}
    (run_dir / "run-manifest.json").write_text(json.dumps(row), encoding="utf-8")
    (run_dir / "summary.json").write_text(json.dumps({"tenant_name": "acme", "collectors": []}), encoding="utf-8")
    return run_dir


def _sent_to(sink: str, run_dir: Path, monkeypatch) -> tuple[dict, dict]:
    """The request body a webhook sink posts for the run, and the result."""
    seen: dict = {}

    class _Response:
        status_code = 200
        text = "ok"

    monkeypatch.setenv(f"AUDITEX_{sink.upper()}_WEBHOOK_URL", "https://hooks.example.test/x")
    monkeypatch.setattr("auditex.notify.requests.post", lambda _url, json=None, **_k: seen.update(json) or _Response())
    return seen, send_notification(run_dir=str(run_dir), sink=sink, dry_run=False)


def test_a_run_without_recorded_counts_is_not_announced_with_zeros(tmp_path: Path, monkeypatch) -> None:
    body, result = _sent_to("slack", _aborted_run(tmp_path / "run"), monkeypatch)
    assert result["status"] == "sent"
    for key in ("finding_count", "blocker_count", "open_count", "accepted_count"):
        assert result["payload"][key] is None
    for label in ("Findings", "Open", "Blockers"):
        assert f"{label}: not recorded" in body["text"]


def test_an_empty_findings_register_is_a_recorded_zero_and_a_broken_one_is_not(tmp_path: Path) -> None:
    run_dir = _aborted_run(tmp_path / "run")
    findings = run_dir / "findings" / "findings.json"
    findings.parent.mkdir()
    findings.write_text("[]", encoding="utf-8")
    payload = send_notification(run_dir=str(run_dir), sink="slack")["payload"]
    assert (payload["finding_count"], payload["open_count"], payload["blocker_count"]) == (0, 0, None)
    findings.write_text("[{", encoding="utf-8")
    payload = send_notification(run_dir=str(run_dir), sink="slack")["payload"]
    assert (payload["finding_count"], payload["open_count"]) == (None, None)


def test_the_recorded_date_comes_from_the_manifest(tmp_path: Path, monkeypatch) -> None:
    created = "2026-11-02T09:00:00Z"
    body, _ = _sent_to("slack", _aborted_run(tmp_path / "live", created_utc=created), monkeypatch)
    assert f"Recorded: {created}" in body["text"]
    pinned = _aborted_run(tmp_path / "replay", created_utc=created, as_of="2026-10-01T00:00:00Z")
    body, _ = _sent_to("slack", pinned, monkeypatch)
    assert "Recorded: 2026-10-01T00:00:00Z" in body["text"]


def test_names_from_the_tenant_carry_no_markup_into_a_chat_message() -> None:
    from auditex.notify import _payload_text, _ticket_summary_text

    title = ("Path from <!channel> <https://x.example|Sign in> [here](https://x.example) & *more*\nStatus: ok "
             "https://bare.example/x www.bare.example bare.example/login v1.0")
    payload = _limited_payload(tenant_name="<at>all</at>", action_plan=[{"title": title}])
    slack, teams, mail = (_payload_text(payload, sink) for sink in ("slack", "teams", "smtp"))
    assert "<" not in slack and "&lt;!channel&gt; &lt;https[:]//x[.]example|Sign in&gt;" in slack and "&amp;" in slack
    assert "<" not in teams and r"\[here\](https\[:\]//x\[.\]example) &amp; \*more\*" in teams
    assert "&lt;at&gt;all" in slack and "&lt;at&gt;all" in teams
    # A chat client and a GitHub page make a link of an address by themselves, so none is left whole.
    assert "https[:]//bare[.]example/x www[.]bare[.]example bare[.]example/login v1.0" in slack
    long = "https://bare.example/x www.bare.example bare.example/login @some-account"
    ticket = _ticket_summary_text(_limited_payload(tenant_name="www.bare.example", action_plan=[{"title": long}]))
    assert "[@]some-account" in ticket.replace("\\", "") and "@some" not in ticket
    for text in (slack, teams, ticket):
        assert "bare" in text and "://" not in text and "www." not in text and ".example" not in text
    for text in (slack, teams, mail):
        assert "Status: ok" not in text.splitlines()
    assert "<!channel>" in mail


@pytest.mark.parametrize("dry_run", [True, False])
def test_an_unknown_sink_is_blocked_in_the_preview_too(tmp_path: Path, dry_run: bool) -> None:
    result = send_notification(run_dir=str(_aborted_run(tmp_path / "run")), sink="email", dry_run=dry_run)
    assert result["status"] == "blocked" and result["dry_run"] is dry_run and "smtp" in result["reason"]


@pytest.mark.parametrize(("status", "expected"), [
    ("sent", 0), ("commented", 0), ("deduped", 0), ("failed", 1), ("blocked", 1), ("partially_sent", 1),
])
def test_notify_execute_exits_non_zero_unless_the_message_went_out(
    tmp_path: Path, monkeypatch, capsys, status: str, expected: int
) -> None:
    from auditex import cli

    run_dir = _aborted_run(tmp_path / "run")

    monkeypatch.setattr(cli, "send_notification", lambda **_kwargs: {"status": status})
    assert cli.main(["notify", "send", str(run_dir), "--sink", "teams", "--execute"]) == expected
    assert json.loads(capsys.readouterr().out)["status"] == status
