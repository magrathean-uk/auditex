from __future__ import annotations

import bisect
import hashlib
import json
import os
import re
import smtplib
import ssl
from collections.abc import Callable
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from azure_tenant_audit.citations import (
    build_citation_summary,
    dedupe_citations,
    relative_source,
)
from azure_tenant_audit.output_redaction import (
    PROFILE_CUSTOMER_PACK,
    assert_snapshot_stable,
    redact_payload,
    snapshot_run,
)

from .collector_scope import PROBE_RESULT
from .run_bundle import RunBundle

# Notifications use the customer-pack profile for every transport. Under D3 it
# has the same redaction rules as the shareable and explainer profiles.
NOTIFY_PROFILE = PROFILE_CUSTOMER_PACK
_PROBE_NOTICE = PROBE_RESULT[0].upper() + PROBE_RESULT[1:]


# E4 redaction: any token-shaped string in an outbound webhook body gets
# replaced before the body leaves the process. Webhook channels (Teams,
# Slack) frequently get archived to long-lived stores (chat history,
# email digests, third-party loggers) — once a credential lands there it
# might never be rotated. Defence-in-depth: assume any long base64 blob
# or JWT-shaped string in a finding's evidence is sensitive and redact
# regardless of whether the key name was on the existing sensitive-key
# allowlist.
_REDACTION_PLACEHOLDER = "[REDACTED]"
# Every pattern is linear in the input: a left boundary so a match can only start where a run of its own alphabet starts
# (not at each of the many overlapping ``eyJ`` of ``"eyJ" * n``), and possessive quantifiers so a failed match never
# backtracks through the run it just read (Python 3.11+).
_TOKEN_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # OAuth Authorization headers: ``Authorization: Bearer <token>`` and
    # bare ``Bearer <token>``.
    (re.compile(r"Bearer\s++[A-Za-z0-9._\-+=/]{8,}+", re.IGNORECASE), "Bearer [REDACTED]"),
    # JWTs (header.payload.signature, base64url everywhere). The header
    # almost always starts with ``eyJ`` (decoded ``{"``).
    (
        re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{15,}+\.[A-Za-z0-9_\-]{15,}+\.[A-Za-z0-9_\-]++"),
        "[REDACTED-JWT]",
    ),
    # Long base64 blobs — DSC export payloads, encrypted credential blobs,
    # PFX-encoded certificates. 200 chars is well above any legitimate
    # short ID / display name and short of a full RSA key dump.
    (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{200,}+={0,2}"), "[REDACTED-BLOB]"),
]
# Sensitive key names whose VALUES (regardless of shape) get fully
# replaced. Mirrors the contracts.py sensitive-keys regex but scoped
# tightly to credentials that should never leave the auditex host.
_SENSITIVE_VALUE_KEY_RE = re.compile(
    r"^(?:client[_-]?secret|secret[_-]?text|app[_-]?secret|password|"
    r"access[_-]?token|refresh[_-]?token|api[_-]?token|api[_-]?key|"
    r"dsc[_-]?export|key[_-]?material)$",
    re.IGNORECASE,
)


def _redact_string(value: str) -> str:
    out = value
    for pattern, replacement in _TOKEN_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def _redact_value(value: Any, current_key: str = "") -> Any:
    """Walk ``value`` and redact token-shaped strings.

    For dict keys that match a sensitive-key name, the entire value is
    replaced with the placeholder regardless of shape (catches values
    that are short / ID-like / not yet token-formatted).
    """
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_text = str(k)
            if _SENSITIVE_VALUE_KEY_RE.match(key_text) and v not in (None, ""):
                out[key_text] = _REDACTION_PLACEHOLDER
            else:
                out[key_text] = _redact_value(v, key_text)
        return out
    if isinstance(value, list):
        return [_redact_value(item, current_key) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item, current_key) for item in value)
    return value


def _run_fingerprint(payload: dict[str, Any]) -> str:
    """Stable per-run fingerprint used to dedup notify-sink tickets.

    Hash includes tenant_name + the resolved run directory, so re-running ``auditex notify send`` against the
    same bundle hits the deduplication path however the path is spelt (``./run``, ``run/``, an absolute path;
    review R161) instead of creating a fresh ticket on each invocation, and two runs of one tenant never share a
    fingerprint. ``send_notification`` computes it from the real run directory
    BEFORE the payload is redacted (redaction replaces the run path) and carries the 16-hex digest in the
    payload as ``run_fingerprint``; it is a one-way hash of the path, so the path itself never leaves.

    The 16-char hex prefix is short enough to embed in a Jira label
    (50-char max per label) and long enough that collisions across an
    operator's portfolio are vanishingly unlikely.
    """
    carried = payload.get("run_fingerprint")
    if isinstance(carried, str) and re.fullmatch(r"[0-9a-f]{16}", carried):
        return carried
    tenant = str(payload.get("tenant_name") or "")
    run_dir = str(payload.get("run_dir") or "")
    if run_dir:
        try:
            run_dir = str(Path(run_dir).resolve())
        except (OSError, RuntimeError):
            pass
    digest = hashlib.sha256(f"{tenant}|{run_dir}".encode()).hexdigest()
    return digest[:16]


def _audit_fingerprint_label(payload: dict[str, Any]) -> str:
    return f"auditex-fp-{_run_fingerprint(payload)}"


_SEARCH_FAILED = "error"


def _keep_auth(request: Any) -> Any:
    """A requests ``auth`` that changes nothing: with one set, requests never looks the host up in ``.netrc``, so no
    other password replaces the configured token or is added to a webhook call. Proxy settings still apply."""
    return request


def _accepted(response: Any) -> bool:
    """Whether the service took the request. Redirects are never followed, so a redirect is a failed send."""
    return response.status_code < 300


def _reply_object(response: Any) -> dict[str, Any]:
    """The JSON object of an accepted reply, or an empty one: a page from something other than the service has none."""
    if not _accepted(response):
        return {}
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _reply_number(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _ticket_outcome(response: Any, reference: Any, done: str) -> dict[str, Any]:
    """The status of a ticket send: ``done`` only when the reply names what was created, so that a sign-in page or a
    gateway that answers 200 is never reported as a ticket."""
    if reference is not None:
        return {"status": done}
    if not _accepted(response):
        return {"status": "failed"}
    return {"status": "failed",
            "reason": "the reply does not name a created ticket or comment; check the service before sending again"}


def _address_problem(sink: str, env_name: str, url: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    """The blocked result for a destination that is not ``https`` or holds a login, which would not be sent, or None.
    The address itself is never repeated."""
    try:
        parsed = urlparse(url)
        safe = parsed.scheme == "https" and bool(parsed.hostname) and "@" not in parsed.netloc
    except ValueError:
        safe = False
    if safe:
        return None
    return {"status": "blocked", "sink": sink, "payload": payload,
            "reason": f"{env_name} must be an https:// address without a login in it; nothing was sent"}


def _jira_search_existing(
    base_url: str, project_key: str, label: str, auth: tuple[str, str]
) -> tuple[str | None, int | str | None]:
    """Look up an existing Auditex issue with the dedup label: ``(issue_key, failure)``.

    Uses GET /rest/api/3/search/jql; Atlassian retired the older GET /rest/api/3/search on Jira Cloud (review
    R161). Any error (network, auth failure, malformed response) gives no key and a ``failure`` (the HTTP status,
    or ``"error"``), and the caller falls through to create the issue and reports that dedup was skipped. Failing
    closed would silently drop notifications during a transient Jira outage.
    """
    jql = f'project = "{project_key}" AND labels = "{label}"'
    url = f"{base_url.rstrip('/')}/rest/api/3/search/jql"
    try:
        response = requests.get(
            url,
            params={"jql": jql, "fields": "summary", "maxResults": 1},
            headers={"accept": "application/json"},
            auth=auth,
            timeout=15,
            allow_redirects=False,
        )
    except Exception:  # noqa: BLE001
        return None, _SEARCH_FAILED
    if not _accepted(response):
        return None, response.status_code
    try:
        issues = response.json().get("issues")
    except (ValueError, AttributeError, TypeError):
        return None, _SEARCH_FAILED
    if issues is None:
        issues = []
    if not isinstance(issues, list):
        return None, _SEARCH_FAILED
    if not issues:
        return None, None
    # A hit that is not an issue with a usable key is a malformed reply, not a miss: dedup is reported as skipped.
    key = issues[0].get("key") if isinstance(issues[0], dict) else None
    if not isinstance(key, str) or not _JIRA_ISSUE_KEY_RE.fullmatch(key):
        return None, _SEARCH_FAILED
    return key, None


# A Jira issue key: the project key (a letter, then letters, digits or underscores) and a positive issue number.
_JIRA_ISSUE_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]*-[1-9][0-9]*")


def _dedup_fields(failure: int | str | None) -> dict[str, Any]:
    """How the dedup search went, for the send result: a skipped search must be visible, not silent."""
    if failure is None:
        return {"dedup": "checked"}
    fields: dict[str, Any] = {"dedup": "skipped"}
    if isinstance(failure, int):
        fields["dedup_http_status"] = failure
    return fields


WEBHOOK_ENV = {
    "teams": "AUDITEX_TEAMS_WEBHOOK_URL",
    "slack": "AUDITEX_SLACK_WEBHOOK_URL",
}
SINKS = (*WEBHOOK_ENV, "smtp", "jira", "github")


def _build_payload(run_dir: str | Path) -> dict[str, Any]:
    bundle = RunBundle(run_dir)
    report_summary = bundle.report_summary()
    action_plan = bundle.action_plan_rows()
    manifest = bundle.manifest()
    findings_rows = bundle.finding_rows()
    report_pack_path, _ = bundle.report_pack()
    action_plan_path, _ = bundle.action_plan()
    _, live_readiness_raw = bundle.live_readiness()
    live_readiness = dict(live_readiness_raw) if isinstance(live_readiness_raw, dict) else {}
    # Rows are counted only when a findings source could be read. Without one the count stays None: it was not recorded.
    counted = bundle.finding_source_state() in {"empty", "recorded"}
    open_count = sum(1 for item in findings_rows if item.get("status") == "open") if counted else None
    accepted_count = sum(1 for item in findings_rows if item.get("status") == "accepted_risk") if counted else None
    row_count = len(findings_rows) if counted else None
    coverage_gaps = [
        dict(item)
        for item in (report_summary.get("coverage_gaps") or manifest.get("coverage_gaps") or [])
        if isinstance(item, dict)
    ]
    gaps_recorded = any(isinstance(source.get("coverage_gaps"), list) for source in (report_summary, manifest))
    provider_scorecard = (
        dict(report_summary.get("provider_scorecard"))
        if isinstance(report_summary.get("provider_scorecard"), dict)
        else dict(manifest.get("provider_scorecard"))
        if isinstance(manifest.get("provider_scorecard"), dict)
        else {}
    )
    # A bundle that failed contract validation is not a usable audit, whatever status its collectors reached. Either
    # record of the failure counts: the manifest's status, or the validation file of a bundle whose manifest has none.
    _, validation = bundle.validation()
    invalid = manifest.get("contract_status") == _INVALID_STATUS or (
        isinstance(validation, dict) and validation.get("valid") is False
    )
    contract_issue_count = manifest.get("contract_issue_count")
    if contract_issue_count is None and isinstance(validation, dict):
        contract_issue_count = validation.get("issue_count")
    probe_mode = manifest.get("probe_mode")
    return {
        "run_dir": str(run_dir),
        "tenant_name": report_summary.get("tenant_name") or manifest.get("tenant_name"),
        "overall_status": _INVALID_STATUS if invalid
        else report_summary.get("overall_status") or manifest.get("overall_status"),
        "contract_status": _INVALID_STATUS if invalid else manifest.get("contract_status"),
        "contract_issue_count": contract_issue_count,
        "as_of": manifest.get("as_of"),
        "created_utc": manifest.get("created_utc"),
        "finding_count": report_summary.get("finding_count", manifest.get("findings_count", row_count)),
        "blocker_count": report_summary.get("blocker_count", manifest.get("blocker_count")),
        "open_count": report_summary.get("open_count", open_count),
        "accepted_count": report_summary.get("accepted_count", accepted_count),
        "provider_scorecard": provider_scorecard,
        "live_readiness": live_readiness,
        "coverage_gap_count": len(coverage_gaps) if gaps_recorded else None,
        "coverage_gaps": coverage_gaps,
        "action_plan": action_plan,
        "report_pack_path": str(report_pack_path) if report_pack_path is not None else None,
        "action_plan_path": str(action_plan_path) if action_plan_path is not None else None,
        **({"probe_mode": probe_mode, "scope_notice": _PROBE_NOTICE} if probe_mode else {}),
    }


def _notification_proof(run_dir: str | Path, payload: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    run_path = Path(run_dir)
    bundle = RunBundle(run_path)
    citations: list[dict[str, Any]] = []
    missing: list[str] = []

    manifest_path = run_path / "run-manifest.json"
    if manifest_path.exists():
        citations.append({"artifact_path": "run-manifest.json", "reason": "Run identity and notification context."})
    else:
        missing.append("run-manifest.json")

    summary_path = bundle._artifact_path("summary_path", "summary.json")
    if summary_path.exists():
        citations.append({"artifact_path": relative_source(summary_path, run_path), "reason": "Run summary used in notification payload."})
    else:
        missing.append("summary.json")

    report_pack_path = payload.get("report_pack_path")
    if report_pack_path:
        path = Path(report_pack_path)
        if path.exists():
            citations.append({"artifact_path": relative_source(path, run_path), "reason": "Report-pack summary and action plan used in notification payload."})
        else:
            missing.append("reports/report-pack.json")
    else:
        missing.append("reports/report-pack.json")

    live_readiness_path, _ = bundle.live_readiness()
    if live_readiness_path is not None:
        citations.append({"artifact_path": relative_source(live_readiness_path, run_path), "reason": "Live-readiness trust signals used in notification payload."})
    else:
        missing.append("live-readiness.json")

    action_plan_path = payload.get("action_plan_path")
    if action_plan_path:
        path = Path(action_plan_path)
        if path.exists():
            citations.append({"artifact_path": relative_source(path, run_path), "reason": "Action-plan rows used in notification payload."})
        else:
            missing.append("reports/action-plan.json")
    elif payload.get("action_plan") and not report_pack_path:
        missing.append("reports/action-plan.json")

    return dedupe_citations(citations), sorted(set(missing))


_TITLE_TENANT_LIMIT = 80
_INVALID_STATUS = "invalid"
_LIMITED_STATUSES = frozenset({"partial", "blocked", "failed", _INVALID_STATUS, "aborted"})
_INVALID_NOTICE = "INVALID RUN: this run failed contract validation and is not a usable audit"


def _run_invalid(payload: dict[str, Any]) -> bool:
    return str(payload.get("overall_status") or "").lower() == _INVALID_STATUS


def _recorded_count(payload: dict[str, Any], key: str) -> int | None:
    """A count the payload recorded, or None: an unrecorded value is never shown as zero."""
    value = payload.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _count_label(value: int | None) -> str:
    return "not recorded" if value is None else str(value)


def _gap_count(payload: dict[str, Any]) -> int | None:
    if "coverage_gap_count" in payload:
        return _recorded_count(payload, "coverage_gap_count")
    gaps = payload.get("coverage_gaps")
    return len(gaps) if isinstance(gaps, list) else None


def _coverage_limited(payload: dict[str, Any]) -> bool:
    status = str(payload.get("overall_status") or "").lower()
    return status in _LIMITED_STATUSES or bool(_gap_count(payload))


def _recorded_date(payload: dict[str, Any]) -> str | None:
    for key in ("recorded_at", "as_of", "created_utc"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return " ".join(value.split())
    return None


def _clean(value: Any, limit: int | None = None) -> str:
    text = " ".join(str(value).split())
    return text if limit is None or len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _gap_messages(payload: dict[str, Any], limit: int = 3) -> tuple[list[str], int]:
    """Up to ``limit`` gap messages and how many more the payload lists."""
    gaps = [gap for gap in payload.get("coverage_gaps") or [] if isinstance(gap, dict)]
    shown = [_clean(gap.get("message") or gap.get("surface") or "coverage gap", 500) for gap in gaps[:limit]]
    return shown, max(len(gaps) - limit, 0)


def _summary_facts(payload: dict[str, Any]) -> dict[str, str]:
    """The key facts of a short summary, in reading order, as plain strings shared by every destination."""
    status = _clean(payload.get("overall_status") or "not recorded")
    facts = {"tenant": _clean(payload.get("tenant_name") or "tenant", 120), "status": status}
    if payload.get("probe_mode"):
        facts["coverage"] = _PROBE_NOTICE.removesuffix(".")
    else:
        facts["coverage"] = "LIMITED - results do not cover everything" if _coverage_limited(payload) else "no limitation recorded"
    recorded = _recorded_date(payload)
    if recorded:
        facts["recorded"] = recorded
    gaps = _gap_count(payload)
    facts["gaps"] = _count_label(gaps)
    shown, more = _gap_messages(payload)
    if shown:
        facts["gap_list"] = "; ".join(shown) + (f"; and {more} more not listed here" if more else "")
    facts["blockers"] = _count_label(_recorded_count(payload, "blocker_count"))
    facts["findings"] = _count_label(_recorded_count(payload, "finding_count"))
    facts["open"] = _count_label(_recorded_count(payload, "open_count"))
    first_action = next((row for row in payload.get("action_plan") or [] if isinstance(row, dict)), {})
    if payload.get("pseudonym_notice"):
        facts["notice"] = _clean(payload["pseudonym_notice"])
    facts["action"] = _clean(first_action.get("title") or first_action.get("id") or "n/a", 160)
    return facts


def _summary_sentences(facts: dict[str, str]) -> list[tuple[str, str]]:
    """(label, value) pairs in the order a reader needs them: outcome and coverage before counts before the action."""
    pairs = [("Status", facts["status"]), ("Coverage", facts["coverage"])]
    if "recorded" in facts:
        pairs.append(("Recorded", facts["recorded"]))
    pairs.append(("Coverage gaps", facts["gaps"]))
    if "gap_list" in facts:
        pairs.append(("Gaps", facts["gap_list"]))
    pairs += [("Blockers", facts["blockers"]), ("Findings", f"{facts['findings']} (open: {facts['open']})"),
              ("Top action", facts["action"])]
    if "notice" in facts:
        pairs.append(("Note", facts["notice"]))
    return pairs


def _ticket_title(payload: dict[str, Any], suffix: str = "") -> str:
    """A ticket title whose outcome survives a long tenant name and the 250-character limit."""
    facts = _summary_facts(payload)
    gaps = "" if facts["gaps"] in ("0", "not recorded") else f", {facts['gaps']} coverage gaps"
    tenant = _clean(payload.get("tenant_name") or "tenant", _TITLE_TENANT_LIMIT)
    lead = "INVALID RUN: " if _run_invalid(payload) else ""
    if payload.get("probe_mode"):
        return f"[Auditex] {lead}{tenant} access check \u2013 {facts['status']}{gaps}{suffix}"
    return f"[Auditex] {lead}{tenant} run \u2013 {facts['status']}{gaps}, {facts['findings']} findings{suffix}"


def _payload_text(payload: dict[str, Any], sink: str) -> str:
    """The text summary for a webhook or an e-mail. Every value from the run is one line and, for a webhook, literal
    text: an app publisher or a guest chooses some of these names and must not place a link or a mention in the chat."""
    escape = _WEBHOOK_ESCAPE.get(sink, str)

    def shown(value: Any) -> str:
        return escape(_clean(value))

    facts = _summary_facts(payload)
    lines = [
        *([_INVALID_NOTICE] if _run_invalid(payload) else []),
        f"Auditex {sink} access check notification" if payload.get("probe_mode") else f"Auditex {sink} notification",
        f"Tenant: {shown(payload.get('tenant_name') or 'unknown')}",
        f"Status: {shown(payload.get('overall_status') or 'unknown')}",
        f"Coverage: {facts['coverage']}",
        *([f"Recorded: {shown(facts['recorded'])}"] if "recorded" in facts else []),
        f"Findings: {facts['findings']}",
        f"Open: {facts['open']}",
        f"Blockers: {facts['blockers']}",
    ]
    provider_scorecard = payload.get("provider_scorecard") if isinstance(payload.get("provider_scorecard"), dict) else {}
    if provider_scorecard:
        lines.append(f"Scorecard: {shown(provider_scorecard.get('grade') or 'unknown')} / {shown(provider_scorecard.get('score', 0))}")
    live_readiness = payload.get("live_readiness") if isinstance(payload.get("live_readiness"), dict) else {}
    if live_readiness:
        lines.append(f"Live readiness: {shown(live_readiness.get('trust_level') or 'unknown')}")
        cannot_trust = live_readiness.get("cannot_trust") or []
        if cannot_trust:
            more = f" (and {len(cannot_trust) - 5} more not listed)" if len(cannot_trust) > 5 else ""
            lines.append("Cannot trust: " + ", ".join(shown(item) for item in cannot_trust[:5]) + more)
    coverage_gaps = payload.get("coverage_gaps") or []
    if coverage_gaps:
        lines.append(f"Coverage gaps: {_count_label(_gap_count(payload))}")
        for gap in coverage_gaps[:3]:
            if isinstance(gap, dict):
                lines.append(f"- {shown(gap.get('message') or gap.get('surface') or 'coverage gap')}")
        if len(coverage_gaps) > 3:
            lines.append(f"- and {len(coverage_gaps) - 3} more not listed here")
    action_plan = payload.get("action_plan") or []
    if action_plan:
        lines.append(f"Top action: {shown(action_plan[0].get('title') or action_plan[0].get('id'))}")
    if payload.get("pseudonym_notice"):
        lines.append(str(payload["pseudonym_notice"]))
    return "\n".join(lines)


def _send_webhook(sink: str, payload: dict[str, Any]) -> dict[str, Any]:
    env_name = WEBHOOK_ENV[sink]
    url = os.environ.get(env_name)
    if not url:
        return {"status": "blocked", "reason": f"{env_name} is not set", "payload": payload}
    if blocked := _address_problem(sink, env_name, url, payload):
        return blocked
    # E4: redact every token-shaped string and every sensitive-key value
    # before the body crosses the process boundary. Both the rendered
    # text and the embedded JSON payload pass through the same walker
    # so adversarial values in finding evidence never reach Teams/Slack.
    redacted_payload = _redact_value(payload)
    body = {
        "text": _redact_string(_payload_text(redacted_payload, sink)),
        "auditex": redacted_payload,
    }
    response = requests.post(url, json=body, timeout=15, allow_redirects=False, auth=_keep_auth)
    return {
        "status": "sent" if _accepted(response) else "failed",
        "sink": sink,
        "payload": payload,
        "http_status": response.status_code,
        "response_text": _webhook_reply(response, url),
    }


def _webhook_reply(response: Any, url: str) -> str:
    """The service's reply, safe to print: a failure keeps only a short service code (``invalid_token``), because any
    longer reply can echo the webhook URL in some spelling; a success reply has the URL removed."""
    text = str(response.text or "")
    if not _accepted(response):
        return text.strip() if re.fullmatch(r"[a-z_]{1,64}", text.strip()) else f"HTTP {response.status_code}"
    return _without_webhook_url(text, url)


def _without_webhook_url(text: str, url: str) -> str:
    """The service's reply with every spelling of the webhook URL (whole, path, query) removed: it is a credential."""
    parsed = urlparse(url)
    pieces = [url, parsed.path + (f"?{parsed.query}" if parsed.query else ""), parsed.query, parsed.path]
    for piece in sorted({piece for piece in pieces if piece and piece != "/"}, key=len, reverse=True):
        text = text.replace(piece, "<webhook-url>")
    return text


def _smtp_ssl_context(allow_self_signed: bool) -> ssl.SSLContext:
    """Build the TLS context the SMTP sink uses for STARTTLS.

    Default: ``ssl.create_default_context()`` — strict verification,
    hostname check enabled, system CA bundle. Suitable for any
    properly-configured outbound relay.

    Opt-in: ``AUDITEX_SMTP_ALLOW_SELF_SIGNED=1`` relaxes both checks.
    Used only for lab / pre-prod relays with non-public CA chains.
    The relaxation surfaces in the response payload so audit trails
    capture the elevated risk.
    """
    context = ssl.create_default_context()
    if allow_self_signed:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _send_smtp(payload: dict[str, Any]) -> dict[str, Any]:
    host = os.environ.get("AUDITEX_SMTP_HOST")
    to_addr = os.environ.get("AUDITEX_SMTP_TO")
    from_addr = os.environ.get("AUDITEX_SMTP_FROM", "auditex@localhost")
    if not host or not to_addr:
        return {
            "status": "blocked",
            "reason": "AUDITEX_SMTP_HOST and AUDITEX_SMTP_TO are required",
            "payload": payload,
        }
    try:
        port = int(os.environ.get("AUDITEX_SMTP_PORT", "25"))
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        return {
            "status": "blocked",
            "reason": "AUDITEX_SMTP_PORT must be a number from 1 to 65535; nothing was sent",
            "payload": payload,
        }
    allow_self_signed = os.environ.get("AUDITEX_SMTP_ALLOW_SELF_SIGNED", "") == "1"
    smtp_user = os.environ.get("AUDITEX_SMTP_USER")
    smtp_password = os.environ.get("AUDITEX_SMTP_PASSWORD")

    message = EmailMessage()
    lead = "INVALID RUN: " if _run_invalid(payload) else ""
    kind = "access check" if payload.get("probe_mode") else "report"
    message["Subject"] = f"{lead}Auditex {kind} for {payload.get('tenant_name') or 'tenant'}"
    message["From"] = from_addr
    message["To"] = to_addr
    message.set_content(_payload_text(payload, "smtp") + "\n\n" + json.dumps(payload, indent=2))

    context = _smtp_ssl_context(allow_self_signed)
    starttls_used = False
    try:
        with smtplib.SMTP(host, port, timeout=15) as client:
            client.ehlo()
            if not client.has_extn("STARTTLS"):
                # E3 contract: refuse to send credentials/findings over a
                # plaintext channel. Operators who genuinely need plaintext
                # delivery should run an internal relay that wraps STARTTLS.
                return {
                    "status": "failed",
                    "sink": "smtp",
                    "payload": payload,
                    "reason": (
                        f"SMTP server {host}:{port} does not advertise STARTTLS; "
                        "auditex refuses to send findings in plaintext"
                    ),
                }
            client.starttls(context=context)
            client.ehlo()
            starttls_used = True
            if smtp_user and smtp_password:
                client.login(smtp_user, smtp_password)
            refused = client.send_message(message)
    except ssl.SSLError as exc:
        return {
            "status": "failed",
            "sink": "smtp",
            "payload": payload,
            "reason": (
                f"SMTP TLS handshake failed: {exc}. Set "
                "AUDITEX_SMTP_ALLOW_SELF_SIGNED=1 if you understand the risk."
            ),
        }
    # smtplib raises only when every recipient is refused; otherwise it returns the refused ones.
    partly: dict[str, Any] = {
        "refused_recipient_count": len(refused),
        "reason": f"the mail server refused {len(refused)} of the recipients in AUDITEX_SMTP_TO; the others were accepted",
    } if refused else {}
    return {
        "status": "partially_sent" if refused else "sent",
        **partly,
        "sink": "smtp",
        "payload": payload,
        "starttls_used": starttls_used,
        "tls_verification_relaxed": allow_self_signed,
    }


def _ticket_summary_text(payload: dict[str, Any]) -> str:
    """The short summary for a Markdown destination (GitHub): the same facts as the plain text, labels in bold."""
    facts = _summary_facts(payload)
    lead = f"**{_INVALID_NOTICE}.** " if _run_invalid(payload) else ""
    kind = "access check" if payload.get("probe_mode") else "audit"
    head = f"{lead}Auditex {kind} for **{_issue_text(facts['tenant'])}**."
    body = " ".join(f"**{label}:** {_issue_text(value)}." for label, value in _summary_sentences(facts))
    return f"{head} {body}"


def _ticket_summary_plain(payload: dict[str, Any]) -> str:
    """The same summary as ordinary prose with no Markdown marks, for a plain text node (Jira) or a text channel."""
    facts = _summary_facts(payload)
    body = " ".join(f"{label}: {value}." for label, value in _summary_sentences(facts))
    lead = f"{_INVALID_NOTICE}. " if _run_invalid(payload) else ""
    kind = "access check" if payload.get("probe_mode") else "audit"
    return f"{lead}Auditex {kind} for {facts['tenant']}. {body}"


# A dot before a letter can be part of a host name (``www.contoso.example``, ``contoso.example/x``).
_HOST_DOT = re.compile(r"(?<=\w)([.\u3002\uff0e\uff61])(?=[^\W\d_])")


def _inert_addresses(text: str) -> str:
    """``text`` with every web address in the usual unclickable spelling (``https[:]//contoso[.]example``): a chat
    client or a Markdown page turns a bare address into a link by itself. Permission names have the form of a host
    name too (``.directory`` is a public domain ending), so they get the brackets as well."""
    return _HOST_DOT.sub(r"[\1]", text.replace("://", "[:]//"))


def _issue_text(text: str) -> str:
    """A run value in a GitHub issue or comment: no markup, no link and no ``@name``, which would notify that account."""
    return _markdown_escape(re.sub(r"@(?=\w)", "[@]", _inert_addresses(text)))


_MARKDOWN_MARKS = re.compile(r"([\\`*_\[\]<>|#])")


def _markdown_escape(text: str) -> str:
    return _MARKDOWN_MARKS.sub(r"\\\1", text)


def _entity_escape(text: str) -> str:
    """The three characters that open links, mentions and tags in a chat message, as Slack asks for them."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# Teams reads both HTML and Markdown in a message text, Slack its own ``<...>`` markup.
_WEBHOOK_ESCAPE: dict[str, Callable[[str], str]] = {
    "teams": lambda text: _markdown_escape(_entity_escape(_inert_addresses(text))),
    "slack": lambda text: _entity_escape(_inert_addresses(text)),
}


# The longest description Jira Cloud and the longest issue or comment body GitHub accept, in characters. A longer one
# is refused whole.
_JIRA_DESCRIPTION_LIMIT = 32_767
_GITHUB_BODY_LIMIT = 65_536


def _fitted_ticket(payload: dict[str, Any], limit: int, render: Callable[[str, str | None], Any]) -> Any:
    """``render(note, payload_json)`` with as much of the payload as ``limit`` allows: all of it, else the first
    action-plan rows, else none. ``note`` says what was left out. The length is that of the JSON on the wire, which is
    never shorter than the text the service counts."""
    rows = payload.get("action_plan") or []

    def fits(body: Any) -> bool:
        return len(json.dumps(body)) <= limit

    def with_rows(count: int) -> Any:
        cut = {**payload, "action_plan": rows[:count], "action_plan_rows_left_out": len(rows) - count}
        note = f" The payload below holds {count} of {len(rows)} action-plan rows: a ticket cannot hold them all."
        return render(note, json.dumps(cut, indent=2))

    whole = render("", json.dumps(payload, indent=2))
    if fits(whole):
        return whole
    # How many of the sizes 1, 2, ... still fit.
    count = bisect.bisect_left(range(len(rows)), True, key=lambda index: not fits(with_rows(index + 1)))
    body = with_rows(count)
    return body if fits(body) else render(" The payload is left out: it is too long for a ticket.", None)


def _send_jira(payload: dict[str, Any]) -> dict[str, Any]:
    base_url = os.environ.get("AUDITEX_JIRA_BASE_URL")
    project_key = os.environ.get("AUDITEX_JIRA_PROJECT_KEY")
    email = os.environ.get("AUDITEX_JIRA_EMAIL")
    token = os.environ.get("AUDITEX_JIRA_API_TOKEN")
    issue_type = os.environ.get("AUDITEX_JIRA_ISSUE_TYPE", "Task")
    missing = [
        var
        for var, value in (
            ("AUDITEX_JIRA_BASE_URL", base_url),
            ("AUDITEX_JIRA_PROJECT_KEY", project_key),
            ("AUDITEX_JIRA_EMAIL", email),
            ("AUDITEX_JIRA_API_TOKEN", token),
        )
        if not value
    ]
    if missing:
        return {
            "status": "blocked",
            "sink": "jira",
            "reason": f"missing env: {', '.join(missing)}",
            "payload": payload,
        }
    if blocked := _address_problem("jira", "AUDITEX_JIRA_BASE_URL", base_url, payload):
        return blocked
    summary = _ticket_title(payload)
    fingerprint = _run_fingerprint(payload)
    dedup_label = _audit_fingerprint_label(payload)
    auth = (email, token)

    # E1 dedup: re-running notify against the same bundle must not create a
    # second Jira issue. Search by stable fingerprint label; skip create when
    # found. Search failures fall through to create (fail-open) so a transient
    # Jira outage never silently drops a notification.
    existing_key, search_failure = _jira_search_existing(base_url, project_key, dedup_label, auth)
    if existing_key:
        return {
            "status": "deduped",
            "sink": "jira",
            "payload": payload,
            "issue_key": existing_key,
            "fingerprint": fingerprint,
        }

    def description(note: str, payload_json: str | None) -> dict[str, Any]:
        blocks: list[dict[str, Any]] = [
            {"type": "paragraph", "content": [{"type": "text", "text": _ticket_summary_plain(payload) + note}]}
        ]
        if payload_json is not None:
            blocks.append({"type": "codeBlock", "attrs": {"language": "json"},
                           "content": [{"type": "text", "text": payload_json}]})
        return {"type": "doc", "version": 1, "content": blocks}

    body = {
        "fields": {
            "project": {"key": project_key},
            "summary": summary[:250],
            "issuetype": {"name": issue_type},
            "labels": ["auditex", dedup_label],
            "description": _fitted_ticket(payload, _JIRA_DESCRIPTION_LIMIT, description),
        }
    }
    url = f"{base_url.rstrip('/')}/rest/api/3/issue"
    response = requests.post(
        url,
        json=body,
        headers={"accept": "application/json", "content-type": "application/json"},
        auth=auth,
        timeout=15,
        allow_redirects=False,
    )
    issue_key = _reply_object(response).get("key")
    if not isinstance(issue_key, str) or not _JIRA_ISSUE_KEY_RE.fullmatch(issue_key):
        issue_key = None
    return {
        **_ticket_outcome(response, issue_key, "sent"),
        "sink": "jira",
        "payload": payload,
        "http_status": response.status_code,
        "response_text": response.text,
        "issue_key": issue_key,
        "fingerprint": fingerprint,
        **_dedup_fields(search_failure),
    }


def _github_api_version(api_root: str) -> str:
    """The REST API version to ask for. GitHub's own hosts take the newest one. GitHub Enterprise Server learnt it only
    in release 3.21, so any other address gets the version that every supported release has (until 10 March 2028)."""
    host = urlparse(api_root).hostname or ""
    return "2026-03-10" if host == "api.github.com" or host.endswith(".ghe.com") else "2022-11-28"


def _github_search_existing_issue(
    api_root: str, repo: str, fingerprint_token: str, token: str
) -> tuple[int | None, str | None, int | str | None]:
    """Search GitHub for an open issue whose title contains the dedup
    token. Returns ``(issue_number, html_url, failure)``: the issue when found, ``(None, None, None)`` on a miss,
    and the HTTP status or ``"error"`` as ``failure`` when the search failed (fail-open, reported as skipped).
    A closed issue is never commented on (``is:open``, review R161).
    """
    query = f'repo:{repo} is:issue is:open in:title "{fingerprint_token}"'
    url = f"{api_root.rstrip('/')}/search/issues"
    try:
        response = requests.get(
            url,
            params={"q": query, "per_page": 1},
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": _github_api_version(api_root),
            },
            timeout=15,
            allow_redirects=False,
            auth=_keep_auth,
        )
    except Exception:  # noqa: BLE001
        return None, None, _SEARCH_FAILED
    if not _accepted(response):
        return None, None, response.status_code
    try:
        items = response.json().get("items")
    except (ValueError, AttributeError, TypeError):
        return None, None, _SEARCH_FAILED
    if items is None:
        items = []
    if not isinstance(items, list):
        return None, None, _SEARCH_FAILED
    if not items:
        return None, None, None
    first = items[0]
    if not isinstance(first, dict):
        return None, None, _SEARCH_FAILED
    number = first.get("number")
    html_url = first.get("html_url")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        return None, None, _SEARCH_FAILED
    return number, (str(html_url) if html_url else None), None


def _send_github(payload: dict[str, Any]) -> dict[str, Any]:
    token = os.environ.get("AUDITEX_GITHUB_TOKEN")
    repo = os.environ.get("AUDITEX_GITHUB_REPO")
    api_root = os.environ.get("AUDITEX_GITHUB_API_ROOT", "https://api.github.com")
    labels_env = os.environ.get("AUDITEX_GITHUB_LABELS", "auditex")
    missing = [
        var
        for var, value in (
            ("AUDITEX_GITHUB_TOKEN", token),
            ("AUDITEX_GITHUB_REPO", repo),
        )
        if not value
    ]
    if missing:
        return {
            "status": "blocked",
            "sink": "github",
            "reason": f"missing env: {', '.join(missing)}",
            "payload": payload,
        }
    if blocked := _address_problem("github", "AUDITEX_GITHUB_API_ROOT", api_root, payload):
        return blocked
    fingerprint = _run_fingerprint(payload)
    fingerprint_token = f"fp:{fingerprint}"
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": _github_api_version(api_root),
    }

    title = _ticket_title(payload, f" ({fingerprint_token})")

    def issue_text(note: str, payload_json: str | None) -> str:
        lines = [_ticket_summary_text(payload) + note]
        if payload_json is not None:
            lines += ["", "```json", payload_json, "```"]
        return "\n".join(lines)

    issue_body_text = _fitted_ticket(payload, _GITHUB_BODY_LIMIT, issue_text)

    # E2 dedup: search for an existing issue whose title contains the
    # fingerprint token. If found, append a comment instead of creating
    # a duplicate. Search failures fall through to create (fail-open).
    existing_number, existing_url, search_failure = _github_search_existing_issue(
        api_root, repo, fingerprint_token, token
    )
    if existing_number is not None:
        comment_url = (
            f"{api_root.rstrip('/')}/repos/{repo}/issues/{existing_number}/comments"
        )
        comment_response = requests.post(
            comment_url,
            json={"body": issue_body_text},
            headers=headers,
            timeout=15,
            allow_redirects=False,
            auth=_keep_auth,
        )
        # A failed comment is a structured failure rather than a fall
        # through that creates a duplicate issue.
        comment_id = _reply_number(_reply_object(comment_response).get("id"))
        return {
            **_ticket_outcome(comment_response, comment_id, "commented"),
            "sink": "github",
            "payload": payload,
            "http_status": comment_response.status_code,
            "response_text": comment_response.text,
            "issue_number": existing_number,
            "issue_url": existing_url,
            "fingerprint": fingerprint,
        }

    body = {
        "title": title[:250],
        "body": issue_body_text,
        "labels": [label.strip() for label in labels_env.split(",") if label.strip()],
    }
    url = f"{api_root.rstrip('/')}/repos/{repo}/issues"
    response = requests.post(
        url,
        json=body,
        headers=headers,
        timeout=15,
        allow_redirects=False,
        auth=_keep_auth,
    )
    reply = _reply_object(response)
    issue_number = _reply_number(reply.get("number"))
    return {
        **_ticket_outcome(response, issue_number, "sent"),
        "sink": "github",
        "payload": payload,
        "http_status": response.status_code,
        "response_text": response.text,
        "issue_number": issue_number,
        "issue_url": reply.get("html_url") if issue_number is not None else None,
        "fingerprint": fingerprint,
        **_dedup_fields(search_failure),
    }


def send_notification(*, run_dir: str, sink: str, dry_run: bool = True) -> dict[str, Any]:
    before = snapshot_run(run_dir)
    payload = _build_payload(run_dir)
    citations, evidence_missing = _notification_proof(run_dir, payload)
    # The run identity is computed from the real run directory before redaction replaces it, and travels in the
    # payload as a one-way digest, so the ticket de-duplication of every sink keeps telling two runs apart.
    payload = {**payload, "run_fingerprint": _run_fingerprint(payload)}
    # Every sink leaves the machine, and so does the envelope this function returns (the preview reaches MCP
    # clients). The payload, the citations (built from the real paths) and every service response pass the shared
    # output redaction with the run's pseudonym key and path spellings; the citation summary is re-derived from the
    # redacted list. Nothing unredacted is handed to a sink or returned.
    envelope = _redact_envelope(
        {
            "sink": sink,
            "payload": payload,
            "citations": citations,
            "citation_summary": build_citation_summary(citations),
            "evidence_missing": evidence_missing,
        },
        run_dir,
    )
    # Compare after redaction and before any network send or preview is returned.
    assert_snapshot_stable(run_dir, before)
    if envelope.get("pseudonym_notice"):
        # A keyless run: the notification itself says its pseudonyms come from a temporary key.
        envelope["payload"] = {**envelope["payload"], "pseudonym_notice": envelope["pseudonym_notice"]}
    payload = envelope["payload"]
    base = envelope
    if sink not in SINKS:
        return {"status": "blocked", "dry_run": dry_run,
                "reason": f"unsupported sink; the sinks are {', '.join(SINKS)}", **base}
    if dry_run:
        return {"status": "planned", "dry_run": True, **base}
    if sink in WEBHOOK_ENV:
        send = lambda: _send_webhook(sink, payload)  # noqa: E731
    elif sink == "smtp":
        send = lambda: _send_smtp(payload)  # noqa: E731
    elif sink == "jira":
        send = lambda: _send_jira(payload)  # noqa: E731
    else:
        send = lambda: _send_github(payload)  # noqa: E731
    try:
        result = send()
    except (requests.RequestException, OSError, smtplib.SMTPException) as exc:
        # R065: a transport error's text can carry the webhook URL (the Slack /services/ path or the Teams sig=
        # query), which is a credential. Report only the exception class; never str(exc).
        result = {
            "status": "failed",
            "sink": sink,
            "error_class": type(exc).__name__,
            "reason": f"{sink} transport error ({type(exc).__name__})",
        }
    return {**_redact_envelope(result, run_dir), **base, "dry_run": False}


def _redact_envelope(envelope: dict[str, Any], run_dir: str) -> dict[str, Any]:
    """The customer-pack redaction over a whole notification result (payload, citations, service responses)."""
    redacted = redact_payload(envelope, run_dirs=[run_dir], profile=NOTIFY_PROFILE)
    return dict(redacted)
