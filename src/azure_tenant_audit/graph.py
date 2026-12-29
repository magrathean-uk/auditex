from __future__ import annotations

import copy
import functools
import logging
import math
import random
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import RequestException, Timeout

from . import auth_context, certificate_auth
from .certificate_auth import CERTIFICATE_ERRORS, CertificateAuthError
from .config import CERTIFICATE_WAY, AuthConfig, check_single_credential
from .logger_hold import LoggerHold
from .versioning import package_user_agent

LOG = logging.getLogger(__name__)
# A certificate token is refreshed this many seconds before msal says it expires.
_CERTIFICATE_REFRESH_MARGIN_SECONDS = 300.0
# msal and its children are silent while the certificate token exchange runs (``logger.exception`` logs a non-JSON token
# endpoint reply raw, at ERROR); restored when the last overlapping exchange ends.
_MSAL_LOG_HOLD = LoggerHold(("msal",), logging.CRITICAL + 1)


GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
# Beta is opt-in per endpoint: only surfaces without a v1.0 equivalent use it, and
# every beta call is recorded with api_version="beta" in coverage and the API ledger.
GRAPH_BETA_ROOT = "https://graph.microsoft.com/beta"
GRAPH_API_ROOTS = {"v1.0": GRAPH_ROOT, "beta": GRAPH_BETA_ROOT}
# Error code of a refused @odata.nextLink; the paging that stopped is recorded as a coverage gap.
NEXT_LINK_REFUSED = "NextLinkRefused"
# A paging safety stop cannot establish a complete collection.
INCOMPLETE_EVIDENCE = "IncompleteEvidence"
# Error code of a request the client refused because it is not a read (see read_only_violation).
READ_ONLY_VIOLATION = "ReadOnlyViolation"
# Error code of a read that was not sent, because its service asked for a longer wait than may be spent on it.
THROTTLE_HOLD = "ThrottleHold"
# Error code of a $batch item whose chunk got no usable answer because batching itself failed: it may be read alone.
BATCH_UNAVAILABLE = "BatchUnavailable"
# A run may spend this many times ``max_retry_wait_seconds`` on waits that a service announced to an earlier read.
_HOLD_WAITS_PER_RUN = 5
# Error code of a redirect the client refused to follow (a host that is not Microsoft, a loop, a downgrade).
REDIRECT_REFUSED = "RedirectRefused"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECTS = 3
# The usage-report functions answer 302 to a short-lived pre-authenticated download URL. Only Microsoft-owned
# download hosts are followed, over HTTPS, and never with the bearer token.
_DOWNLOAD_HOST_SUFFIXES = (
    ".office.com",
    ".office.net",
    ".office365.com",
    ".microsoft.com",
    ".microsoftonline.com",
    ".sharepoint.com",
    ".azureedge.net",
    ".windows.net",
)
# The Graph read guard (read_only_violation, via _enforce_read_only first in _request) allows only:
#   GET, body-free, to https://graph.microsoft.com (class 1 tenant read); redirect hops are GET-only
#   to the allowed download hosts (_follow_redirects);
#   POST only to /v1.0/$batch or /beta/$batch, every sub-request a body-free, relative GET
#   (class 3 Graph $batch).
# The only other non-GET calls in this module are token POSTs to the Entra authority (class 2: msal in
# _certificate_exchange for the reader app's certificate credential), which never pass through _request.
# tests/test_http_verb_allowlist.py holds the frozen allow-list; a new non-GET site fails it.
READ_ONLY_METHODS = frozenset({"GET"})
_BATCH_ENVELOPE_KEYS = frozenset({"requests"})
_BATCH_INNER_KEYS = frozenset({"id", "method", "url", "headers", "dependsOn"})
_MISSING_BATCH_ITEM = object()
_BODY_KWARGS = frozenset({"json", "data", "files"})
# Headers that make a server treat a GET or POST as another method; a read never needs them.
_METHOD_OVERRIDE_HEADERS = frozenset({"x-http-method-override", "x-http-method", "x-method-override"})


def graph_url(path: str, api_version: str = "v1.0") -> str:
    """Return the full Graph URL for ``path`` under the requested API version."""
    if path.startswith("http"):
        return path
    try:
        root = GRAPH_API_ROOTS[api_version]
    except KeyError as exc:
        raise ValueError(f"Unsupported Graph api_version: {api_version!r}") from exc
    return f"{root}{path}"


def graph_host_url(url: str) -> bool:
    """Whether url is an HTTPS URL on the Microsoft Graph host the client talks to."""
    if not isinstance(url, str):
        return False
    parsed = urlparse(url)
    return parsed.scheme == "https" and parsed.hostname == urlparse(GRAPH_ROOT).hostname


def redacted_url(url: str) -> str:
    """``scheme://host/path`` of a URL: the query of a pre-authenticated download URL is a credential."""
    parsed = urlparse(str(url))
    return f"{parsed.scheme}://{parsed.hostname or ''}{parsed.path}" if parsed.scheme else str(url).split("?", 1)[0]


def download_host_allowed(url: str) -> bool:
    """Whether a redirect target is an HTTPS URL on a Microsoft-owned download host."""
    parsed = urlparse(str(url))
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and any(host.endswith(suffix) for suffix in _DOWNLOAD_HOST_SUFFIXES)


GRAPH_BATCH_CHUNK_SIZE = 20
# Per-item answers inside a $batch response that are re-sent (only those items) after the item's Retry-After.
BATCH_RETRY_STATUSES = frozenset({429, 503, 504})
TOKEN_URL_TEMPLATE = "{authority}{tenant_id}/oauth2/v2.0/token"


def graph_batch_url(url: Any) -> bool:
    """Whether url is exactly the Microsoft Graph ``/$batch`` endpoint (v1.0 or beta), with no query."""
    if not isinstance(url, str) or not graph_host_url(url):
        return False
    parsed = urlparse(url)
    return parsed.path in {"/v1.0/$batch", "/beta/$batch"} and not parsed.query and not parsed.params


def batch_inner_requests(kwargs: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The inner requests of a ``$batch`` call, or None when the body is not a plain ``{"requests": [...]}``."""
    if set(kwargs) != {"json"}:
        return None
    body = kwargs.get("json")
    if not isinstance(body, dict) or set(body) != _BATCH_ENVELOPE_KEYS:
        return None
    inner = body.get("requests")
    if not isinstance(inner, list) or not all(isinstance(item, dict) for item in inner):
        return None
    return inner


def _override_header(headers: Any) -> str | None:
    if isinstance(headers, dict):
        for name in headers:
            if str(name).strip().lower() in _METHOD_OVERRIDE_HEADERS:
                return str(name)
    return None


def read_only_violation(method: Any, url: Any, kwargs: dict[str, Any]) -> str | None:
    """Why a request is not a read, or None when it may be sent.

    Allowed: ``GET`` without a body, and ``POST`` to ``/$batch`` whose inner requests are all
    relative ``GET`` calls without a body. Requests go only to https://graph.microsoft.com, so the
    bearer token never leaves it, and no method-override header may be set. Everything else is
    refused before any network call.
    """
    if not graph_host_url(url):
        return "requests may only go to https://graph.microsoft.com"
    override = _override_header(kwargs.get("headers"))
    if override:
        return f"the {override} header could turn a read into a write"
    verb = method.upper() if isinstance(method, str) else ""
    if verb in READ_ONLY_METHODS:
        if _BODY_KWARGS & set(kwargs):
            return "a GET request must not carry a body"
        return None
    if verb == "POST":
        if not graph_batch_url(url):
            return "POST is only allowed to the Microsoft Graph /$batch endpoint"
        inner = batch_inner_requests(kwargs)
        if inner is None:
            return "a $batch request must be a plain JSON body with a requests list"
        for item in inner:
            inner_method = item.get("method")
            if not isinstance(inner_method, str) or inner_method.upper() not in READ_ONLY_METHODS:
                return f"a $batch request contains a non-GET inner request ({inner_method!r})"
            inner_url = item.get("url")
            if not isinstance(inner_url, str) or not inner_url.startswith("/") or inner_url.startswith("//"):
                return "a $batch inner request must use a relative Graph path"
            if "body" in item or set(item) - _BATCH_INNER_KEYS:
                return "a $batch inner request must not carry a body"
            if _override_header(item.get("headers")):
                return "a $batch inner request must not set a method-override header"
        return None
    return f"{verb or repr(method)} is not a read method"


def _batch_summary(kwargs: dict[str, Any]) -> dict[str, Any]:
    inner = batch_inner_requests(kwargs) or []
    return {
        "size": len(inner),
        "methods": sorted({str(item.get("method", "")).upper() for item in inner}),
        "urls": [str(item.get("url", "")) for item in inner],
    }


@dataclass(frozen=True)
class ThrottlePolicy:
    min_delay_seconds: float
    jitter_seconds: float
    rate_limit_retries: int
    server_error_retries: int
    permission_stop_after: int
    base_backoff_seconds: float
    # Total time a $batch call may spend waiting to re-send its throttled or unavailable items.
    max_retry_wait_seconds: float = 120.0


THROTTLE_POLICIES: dict[str, ThrottlePolicy] = {
    "fast": ThrottlePolicy(
        min_delay_seconds=0.0,
        jitter_seconds=0.0,
        rate_limit_retries=3,
        server_error_retries=2,
        permission_stop_after=0,
        base_backoff_seconds=1.0,
        max_retry_wait_seconds=30.0,
    ),
    "safe": ThrottlePolicy(
        min_delay_seconds=0.2,
        jitter_seconds=0.1,
        rate_limit_retries=4,
        server_error_retries=3,
        permission_stop_after=2,
        base_backoff_seconds=1.5,
        max_retry_wait_seconds=120.0,
    ),
    "ultra-safe": ThrottlePolicy(
        min_delay_seconds=0.75,
        jitter_seconds=0.25,
        rate_limit_retries=5,
        server_error_retries=4,
        permission_stop_after=1,
        base_backoff_seconds=2.0,
        max_retry_wait_seconds=300.0,
    ),
}


@dataclass
class _WaitBudget:
    """The seconds one ``$batch`` chunk or one request may still spend waiting to retry, shared by all its retries."""

    remaining: float
    spent: float = 0.0

    def allows(self, seconds: float) -> bool:
        return math.isfinite(seconds) and seconds <= self.remaining

    def take(self, seconds: float) -> None:
        self.remaining -= seconds
        self.spent += seconds


# Phrases and error codes of a Graph answer that refuses a read for a missing licence, not a missing permission. The
# phrases match those collectors.base._classify_graph_error maps to license_required.
_LICENCE_PHRASES = (
    "premium license",
    "spo license",
    "not licensed",
    "does not have a license",
    "license is required",
    "needs to have microsoft entra id p2",
    "governance license",
)


def _licence_refusal(response: Any) -> bool:
    """Whether a 403 answer names a missing licence rather than a missing permission."""
    try:
        payload = response.json()
    except ValueError:
        payload = None
    code, message = "", str(getattr(response, "text", "") or "")
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        code = str(payload["error"].get("code") or "")
        message = str(payload["error"].get("message") or message)
    if "license" in code.lower() or "licence" in code.lower():
        return True
    lower = message.lower()
    return any(phrase in lower for phrase in _LICENCE_PHRASES)


def _token_refused(response: Any) -> bool:
    """Whether a 401 answer refuses the token itself. Intune and Defender also answer 401 for a missing scope or service."""
    try:
        payload = response.json()
    except ValueError:
        return False
    error = payload.get("error") if isinstance(payload, dict) else None
    return isinstance(error, dict) and error.get("code") == "InvalidAuthenticationToken"


def error_only_body(payload: Any) -> bool:
    """Whether an answer holds an error object and no data, whatever its HTTP status says."""
    return (
        isinstance(payload, dict) and bool(payload.get("error"))
        and all(key == "error" or str(key).startswith("@") for key in payload)
    )


def _retry_after_seconds(value: str | None) -> float | None:
    """The seconds a ``Retry-After`` header asks for; None for an HTTP date, NaN or infinity, which give no usable delay."""
    try:
        seconds = float(value) if value else math.nan
    except ValueError:
        return None
    return seconds if math.isfinite(seconds) else None


def _path_parts(url: str) -> list[str]:
    """The path segments of a Graph URL without the API version and without function arguments."""
    parts = [item.split("(", 1)[0] for item in urlparse(url).path.split("/") if item]
    return parts[1:] if parts and parts[0] in {"v1.0", "beta"} else parts


def _off_graph_reason(response: Any) -> str:
    """An error from the download host after a redirect: its body can echo the signed URL (a credential), so only the
    host and status are kept (R158)."""
    host = urlparse(str(getattr(response, "url", "") or "")).hostname or "unknown"
    return f"HTTP {response.status_code} from download host {host}"


class GraphError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        request: str | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.request = request
        self.error_code = error_code


def keep_authorization(prepared: Any) -> Any:
    """A requests auth hook that leaves the request as it was built.

    Without an explicit ``auth``, requests looks the host up in the user's ``.netrc`` and puts that login in the
    Authorization header, over the bearer token or on a hop that must carry none.
    """
    return prepared


class _TokenOnlySession(requests.Session):
    def __init__(self) -> None:
        super().__init__()
        self.auth = keep_authorization

    def rebuild_auth(self, prepared_request: Any, response: Any) -> None:
        """Drop the Authorization header where requests would, without its ``.netrc`` lookup for the next address."""
        if "Authorization" in prepared_request.headers and self.should_strip_auth(response.request.url, prepared_request.url):
            del prepared_request.headers["Authorization"]


def token_only_session() -> requests.Session:
    """A session that never reads ``.netrc``, on a redirect either; proxy and CA settings of the environment still apply."""
    return _TokenOnlySession()


def _certificate_exchange_session(timeout: float | None) -> requests.Session:
    """The session for msal's token request, set up as msal does for its own: one retry and a timeout on every call."""
    session = token_only_session()
    session.request = functools.partial(session.request, timeout=timeout)  # type: ignore[method-assign]
    session.mount("https://", HTTPAdapter(max_retries=1))
    return session


@dataclass
class GraphClient:
    auth: AuthConfig
    session: requests.Session = field(default_factory=token_only_session)
    _token: str | None = None
    audit_event: Callable[[str, str, dict[str, Any] | None], None] | None = None
    # Explicit caller backstop only; ordinary inventories have no page-count ceiling.
    max_pages: int | None = None
    _next_request_not_before: float = field(default=0.0, init=False)
    _permission_failures: dict[str, int] = field(default_factory=dict, init=False)
    _token_claims: dict[str, Any] | None = field(default=None, init=False)
    # Service -> monotonic time before which it asked not to be called, from a Retry-After that was not waited out.
    _hold_until: dict[str, float] = field(default_factory=dict, init=False)
    _hold_budget: _WaitBudget | None = field(default=None, init=False)
    _shared_wait: _WaitBudget | None = field(default=None, init=False)
    # Certificate credential runtime, process memory only: one msal app and
    # scope -> (token, monotonic refresh deadline, wall-clock refresh deadline).
    _certificate_app: Any = field(default=None, init=False, repr=False, compare=False)
    _certificate_tokens: dict[str, tuple[str, float, float]] = field(default_factory=dict, init=False, repr=False, compare=False)
    # Set when a freshly minted token was refused as well: minting again would not help.
    _new_token_refused: bool = field(default=False, init=False, repr=False, compare=False)
    _certificate_lock: Any = field(default_factory=threading.Lock, init=False, repr=False, compare=False)
    # Injected clock for tests: a monotonic reading and a wait; None uses time.monotonic and time.sleep.
    clock: Callable[[], float] | None = field(default=None, repr=False, compare=False)
    sleep: Callable[[float], None] | None = field(default=None, repr=False, compare=False)

    def _sleep(self, seconds: float) -> None:
        (self.sleep or time.sleep)(seconds)

    def _monotonic(self) -> float:
        return (self.clock or time.monotonic)()

    def _emit(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        if self.audit_event is None:
            return
        try:
            self.audit_event(event, message, details)
        except Exception:  # noqa: BLE001
            LOG.exception("Failed to emit audit event.")

    @staticmethod
    def _params_overview(params: dict[str, Any] | None) -> dict[str, Any]:
        if not params:
            return {}
        return {key: params[key] for key in params.keys()}

    def _token_url(self) -> str:
        return TOKEN_URL_TEMPLATE.format(
            authority=self.auth.authority.rstrip("/") + "/",
            tenant_id=self.auth.tenant_id,
        )

    def _throttle_policy(self) -> ThrottlePolicy:
        return THROTTLE_POLICIES.get(self.auth.throttle_mode, THROTTLE_POLICIES["safe"])

    def _request_family(self, url: str, params: Any = None) -> str:
        """What a permission refusal counts for: the whole path, and ``signInActivity``, which needs its own permission.

        Neighbouring paths often need different permissions (serviceAnnouncement/issues and /messages), and one object can
        be refused where the next one is not, so a refusal never stops the read of another path.
        """
        family = "/".join(_path_parts(url)) or "root"
        selected = f"{urlparse(url).query} {params.get('$select') if isinstance(params, dict) else ''}"
        return f"{family}?signInActivity" if "signinactivity" in selected.lower() else family

    @staticmethod
    def _throttle_service(url: str) -> str:
        """The service whose throttling a read shares: the first path segment, or one mailbox (Exchange limits each)."""
        parts = _path_parts(url)
        if len(parts) > 2 and parts[0] == "users" and parts[2].lower() in {"mailfolders", "mailboxsettings"}:
            return f"users/{parts[1]}/mailbox"
        return parts[0] if parts else "root"

    def _note_throttle(self, url: str, retry_after: str | None) -> None:
        """Remember a ``Retry-After`` that is not waited out, so that the next read of the service does not ignore it."""
        seconds = _retry_after_seconds(retry_after)
        if seconds is not None and seconds > 0:
            self._remember_throttle_deadline(url, self._monotonic() + seconds)

    def _remember_throttle_deadline(self, url: str, deadline: float) -> None:
        service = self._throttle_service(url)
        self._hold_until[service] = max(self._hold_until.get(service, 0.0), deadline)

    def _held_seconds(self, url: str) -> float:
        return max(self._hold_until.get(self._throttle_service(url), 0.0) - self._monotonic(), 0.0)

    def _wait_for_holds(self, urls: list[str], wait_budget: _WaitBudget) -> list[str]:
        """Wait until the services of ``urls`` may be called again; return the urls whose wait is too long to spend."""
        if self._hold_budget is None:
            self._hold_budget = _WaitBudget(self._throttle_policy().max_retry_wait_seconds * _HOLD_WAITS_PER_RUN)
        waits = {url: seconds for url in urls if (seconds := self._held_seconds(url)) > 0}
        refused = [url for url, seconds in waits.items() if not (wait_budget.allows(seconds) and self._hold_budget.allows(seconds))]
        seconds = max((seconds for url, seconds in waits.items() if url not in refused), default=0.0)
        if seconds > 0:
            services = sorted({self._throttle_service(url) for url in waits if url not in refused})
            self._emit(
                "graph.request.throttle_wait",
                "Waiting until a throttled service may be called again",
                {"services": services, "wait_seconds": seconds, "mode": self.auth.throttle_mode},
            )
            self._take_wait(wait_budget, seconds)
            self._hold_budget.take(seconds)
            for service in services:
                self._hold_until.pop(service, None)
        if refused:
            self._emit(
                "graph.request.throttle_hold",
                "Not sent: the service asked for a longer wait",
                {
                    "urls": refused,
                    "services": sorted({self._throttle_service(url) for url in refused}),
                    "remaining_seconds": round(max(waits[url] for url in refused), 3),
                    "mode": self.auth.throttle_mode,
                },
            )
        return refused

    def _hold_message(self, url: str) -> str:
        return (
            f"Not sent: Microsoft Graph asked to wait {math.ceil(self._held_seconds(url))} more seconds before the next "
            f"request to '{self._throttle_service(url)}', longer than throttle mode '{self.auth.throttle_mode}' allows."
        )

    @contextmanager
    def shared_wait(self) -> Iterator[None]:
        """The single reads inside the block share one retry-wait allowance, as the items of a ``$batch`` chunk do."""
        previous, self._shared_wait = self._shared_wait, _WaitBudget(self._throttle_policy().max_retry_wait_seconds)
        try:
            yield
        finally:
            self._shared_wait = previous

    def _apply_pacing(self, *, method: str, url: str, attempt: int) -> None:
        now = self._monotonic()
        if self._next_request_not_before <= now:
            return
        wait_seconds = round(self._next_request_not_before - now, 3)
        if wait_seconds <= 0:
            return
        self._emit(
            "graph.request.pacing",
            "Waiting before next Graph request",
            {
                "method": method,
                "url": url,
                "attempt": attempt,
                "delay_seconds": wait_seconds,
                "mode": self.auth.throttle_mode,
            },
        )
        self._sleep(wait_seconds)
        self._next_request_not_before = 0.0

    def _arm_next_request_delay(self) -> None:
        policy = self._throttle_policy()
        delay_seconds = policy.min_delay_seconds
        if policy.jitter_seconds > 0:
            delay_seconds += random.uniform(0.0, policy.jitter_seconds)
        self._next_request_not_before = self._monotonic() + delay_seconds

    def _retry_delay(self, attempt: int, *, retry_after: str | None = None) -> float:
        policy = self._throttle_policy()
        seconds = _retry_after_seconds(retry_after)
        if seconds is not None:
            return max(seconds, policy.base_backoff_seconds)
        return round(policy.base_backoff_seconds * (2 ** max(0, attempt - 1)), 2)

    def ensure_token(self) -> str:
        """The Graph token, minted from the reader app's certificate (DEC-107); there is no other credential."""
        if self.auth.certificate is not None:
            # Certificate tokens carry a refresh deadline, so the cached _token is not trusted alone.
            return self._certificate_token(self.auth.graph_scope)
        if self._token:
            # Offline tests inject a constructed token here; no product path sets it.
            return self._token
        raise GraphError(f"No certificate credential. {CERTIFICATE_WAY}.", error_code="certificate_required")

    def app_token_for(self, scope: str) -> str | None:
        """App token for another resource (e.g. Exchange Online), minted from the certificate, or None.

        A token that cannot be acquired is None (the collector records a named gap); without a certificate
        there is no token for any other resource.
        """
        if self.auth.certificate is None:
            return None
        try:
            return self._certificate_token(scope)
        except GraphError:
            if scope == self.auth.graph_scope:
                raise
            return None

    def _certificate_token(self, scope: str) -> str:
        """An app token from the certificate credential, cached in memory until its refresh deadline."""
        with self._certificate_lock:
            cached = self._certificate_tokens.get(scope)
            # The monotonic clock stands still while the computer sleeps, the wall clock can be set back: either one expires it.
            if cached is not None and time.monotonic() < cached[1] and time.time() < cached[2]:
                return cached[0]
            self._certificate_tokens.pop(scope, None)
            check_single_credential(self.auth)
            started, started_wall = time.monotonic(), time.time()
            # Events name the mode, endpoint and scope only: no assertion, key, token or vendor diagnostic.
            self._emit(
                "graph.token.requested",
                "Requesting certificate app token",
                {"mode": "certificate", "token_url": self._token_url(), "scope": scope},
            )
            token, lifetime, failure = self._certificate_exchange(scope)
            duration_ms = round((time.monotonic() - started) * 1000, 2)
            if failure is not None or token is None:
                self._emit(
                    "graph.token.failed",
                    "Certificate token request failed",
                    {"mode": "certificate", "scope": scope, "error_code": failure, "duration_ms": duration_ms},
                )
                # A GraphError, so each Graph read fails as it does for a refused secret, with a fixed message.
                code = failure if failure == "certificate_authority_refused" else "certificate_token_failed"
                raise GraphError(CERTIFICATE_ERRORS[code], error_code=code)
            usable = max(0.0, lifetime - _CERTIFICATE_REFRESH_MARGIN_SECONDS)
            self._certificate_tokens[scope] = (token, started + usable, started_wall + usable)
            if scope == self.auth.graph_scope:
                self._token = token
            self._emit(
                "graph.token.succeeded",
                "Certificate app token acquired",
                {"mode": "certificate", "scope": scope, "duration_ms": duration_ms},
            )
            return token

    def _drop_refused_token(self, token: str) -> bool:
        """Forget a Graph token that Graph refused, so that the next one is minted; False when a new one cannot help."""
        if self.auth.certificate is None or self._new_token_refused:
            return False
        with self._certificate_lock:
            cached = self._certificate_tokens.get(self.auth.graph_scope)
            if cached is not None and cached[0] == token:
                del self._certificate_tokens[self.auth.graph_scope]
                # msal keeps the token in its own cache and would hand it out again.
                self._certificate_app = None
        return True

    def _certificate_exchange(self, scope: str) -> tuple[str | None, float, str | None]:
        """Run msal inside one frame; every failure comes back as a fixed code, never an exception or body.

        msal's loggers are held silent for the exchange: msal logs a token endpoint reply that is not JSON, raw, at
        ERROR before the failure reaches this frame, and that body can carry a token.
        """
        try:
            with _MSAL_LOG_HOLD.hold():
                app = self._certificate_app
                if app is None:
                    authority = certificate_auth.certificate_authority(self.auth.authority, self.auth.tenant_id)
                    app = certificate_auth.build_confidential_client(
                        self.auth.certificate,
                        client_id=self.auth.client_id,
                        authority=authority,
                        timeout=self.auth.timeout_seconds,
                        http_client=_certificate_exchange_session(self.auth.timeout_seconds),
                    )
                    self._certificate_app = app
                result = app.acquire_token_for_client(scopes=[scope])
        except CertificateAuthError as exc:
            return None, 0.0, exc.error_code
        except Exception:  # noqa: BLE001 - msal and transport messages can carry request material
            return None, 0.0, "certificate_token_failed"
        token = result.get("access_token") if isinstance(result, dict) else None
        if not isinstance(token, str) or not token:
            return None, 0.0, certificate_auth.safe_oauth_error(result)
        lifetime = result.get("expires_in")
        if isinstance(lifetime, bool) or not isinstance(lifetime, (int, float)) or not math.isfinite(lifetime) or lifetime <= 0:
            return None, 0.0, "certificate_token_failed"
        return token, float(lifetime), None

    def token_claims(self) -> dict[str, Any]:
        if self._token_claims is not None:
            return dict(self._token_claims)
        try:
            token = self.ensure_token()
            self._token_claims = dict(auth_context.inspect_token_claims(token))
        except Exception:  # noqa: BLE001
            self._token_claims = {}
        return dict(self._token_claims)

    def _enforce_read_only(self, method: str, url: str, kwargs: dict[str, Any]) -> None:
        """Refuse any request that is not a read, before a token is acquired or the network is touched."""
        reason = read_only_violation(method, url, kwargs)
        if reason is None:
            return
        self._emit(
            "graph.request.refused",
            "Refused a Graph request that is not a read",
            {"method": str(method), "url": str(url), "reason": reason},
        )
        raise GraphError(
            f"Refusing {method} {url}: {reason}.",
            request=str(url),
            error_code=READ_ONLY_VIOLATION,
        )

    def _request(self, method: str, url: str, *, wait_budget: _WaitBudget | None = None, **kwargs: Any) -> requests.Response:
        self._enforce_read_only(method, url, kwargs)
        # Send one Graph request, retrying 429 and 5xx answers within the throttle policy. The read guard above stays
        # the first statement (tests/test_http_verb_allowlist.py). ``wait_budget`` is the shared retry-wait allowance
        # of a ``$batch`` chunk, or of this one request when None: a retry whose wait would pass it is not slept and the
        # last answer is returned instead.
        token = self.ensure_token()
        headers = kwargs.pop("headers", {})
        headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": package_user_agent(),
            }
        )
        if wait_budget is None:
            # Every read has a retry-wait bound, not only a $batch chunk (R104): a Retry-After past it is not slept, and
            # the throttled answer is returned so the read becomes a recorded gap instead of a run that looks hung.
            wait_budget = self._shared_wait or _WaitBudget(self._throttle_policy().max_retry_wait_seconds)
        attempt = 0
        reauthenticated = False
        family = self._request_family(url, kwargs.get("params"))
        permission_stop_after = self._throttle_policy().permission_stop_after
        while True:
            attempt += 1
            if permission_stop_after and self._permission_failures.get(family, 0) >= permission_stop_after:
                self._emit(
                    "graph.request.permission_stop",
                    "Skipping request after repeated permission failures",
                    {"method": method, "url": url, "family": family, "attempt": attempt},
                )
                raise GraphError(
                    f"Permission stop triggered for Graph family '{family}'.",
                    status=403,
                    request=url,
                    error_code="PermissionStop",
                )
            if attempt == 1 and self._wait_for_holds([url], wait_budget):
                raise GraphError(self._hold_message(url), status=429, request=url, error_code=THROTTLE_HOLD)
            self._apply_pacing(method=method, url=url, attempt=attempt)
            request_start = time.time()
            started: dict[str, Any] = {
                "method": method,
                "url": url,
                "attempt": attempt,
                "params": self._params_overview(kwargs.get("params")),
            }
            if graph_batch_url(url):
                # The inner calls are what the API ledger reports, so they are recorded here (paths only, no bodies).
                started["batch"] = _batch_summary(kwargs)
            self._emit("graph.request.started", "Graph request started", started)
            try:
                # Redirects are followed by hand (see _follow_redirects): the host check and the audit log must
                # see every hop, and the bearer token must never be sent to a host that is not Graph.
                response = self.session.request(
                    method, url, headers=headers, timeout=self.auth.timeout_seconds, allow_redirects=False, **kwargs
                )
            except RequestException as exc:  # noqa: BLE001
                self._emit(
                    "graph.request.exception",
                    "Graph request raised exception",
                    {"method": method, "url": url, "error": str(exc), "attempt": attempt},
                )
                self._retry_transport_error(exc, method=method, url=url, attempt=attempt, wait_budget=wait_budget)
                continue
            duration_ms = round((time.time() - request_start) * 1000, 2)
            self._emit(
                "graph.request.completed",
                "Graph request finished",
                {
                    "method": method,
                    "url": url,
                    "status": response.status_code,
                    "attempt": attempt,
                    "duration_ms": duration_ms,
                    "response_length": len(response.text),
                },
            )
            if response.status_code in _REDIRECT_STATUSES:
                try:
                    response = self._follow_redirects(response, method, url, headers)
                except (Timeout, RequestsConnectionError) as exc:
                    # A blip on an allowed download hop is retried from the Graph URL, which mints a fresh signed
                    # link, within the same bound as a blip on Graph itself (R033). The error is already redacted.
                    self._retry_transport_error(exc, method=method, url=url, attempt=attempt, wait_budget=wait_budget)
                    continue
            if response.status_code == 401 and _token_refused(response):
                if reauthenticated:
                    self._new_token_refused = True
                elif self._drop_refused_token(token):
                    reauthenticated = True
                    token = self.ensure_token()
                    headers["Authorization"] = f"Bearer {token}"
                    self._emit(
                        "graph.request.retry",
                        "Token refused, retrying once with a new one",
                        {"method": method, "url": url, "attempt": attempt, "backoff_seconds": 0.0, "reason": "token_refused"},
                    )
                    continue
            if response.status_code == 403 and permission_stop_after:
                # A licence answer is not a permission refusal: sibling reads of the family may still be licensed or
                # take another path (R004), so only genuine authorisation refusals count toward the stop.
                if not _licence_refusal(response):
                    self._permission_failures[family] = self._permission_failures.get(family, 0) + 1
            elif response.status_code < 400:
                self._permission_failures.pop(family, None)

            if response.status_code == 429 and attempt <= self._throttle_policy().rate_limit_retries:
                retry_after = self._retry_delay(attempt, retry_after=response.headers.get("Retry-After"))
                if self._over_wait_budget(wait_budget, retry_after, method=method, url=url, attempt=attempt):
                    self._note_throttle(url, response.headers.get("Retry-After"))
                    self._arm_next_request_delay()
                    return response
                LOG.warning("Graph rate limit. Retry in %s seconds.", retry_after)
                self._emit(
                    "graph.request.retry",
                    "Rate limited, retrying request",
                    {
                        "method": method,
                        "url": url,
                        "retry_after_sec": retry_after,
                        "backoff_seconds": retry_after,
                        "attempt": attempt,
                        "reason": "rate_limit",
                    },
                )
                self._take_wait(wait_budget, retry_after)
                continue
            if response.status_code >= 500 and attempt <= self._throttle_policy().server_error_retries:
                backoff_seconds = self._retry_delay(attempt, retry_after=response.headers.get("Retry-After"))
                if self._over_wait_budget(wait_budget, backoff_seconds, method=method, url=url, attempt=attempt):
                    self._note_throttle(url, response.headers.get("Retry-After"))
                    self._arm_next_request_delay()
                    return response
                LOG.warning(
                    "Graph server error (%s). Retrying (%s/%s).",
                    response.status_code,
                    attempt,
                    self._throttle_policy().server_error_retries,
                )
                self._emit(
                    "graph.request.retry",
                    "Server error, retrying request",
                    {
                        "method": method,
                        "url": url,
                        "status": response.status_code,
                        "attempt": attempt,
                        "backoff_seconds": backoff_seconds,
                        "reason": "server_error",
                    },
                )
                self._take_wait(wait_budget, backoff_seconds)
                continue
            if response.status_code == 429 or response.status_code >= 500:
                self._note_throttle(url, response.headers.get("Retry-After"))
            self._arm_next_request_delay()
            return response

    def _retry_transport_error(
        self, exc: RequestException, *, method: str, url: str, attempt: int, wait_budget: _WaitBudget | None
    ) -> None:
        """Wait before retrying a read timeout or dropped connection, or re-raise ``exc`` when it may not be retried.

        A transport blip is retried like a 5xx (R033): one network blip must not fail an endpoint or cut a long paged
        list. Other request errors (a bad URL, a refused redirect) are not retried.
        """
        if not isinstance(exc, (Timeout, RequestsConnectionError)):
            raise exc
        if attempt > self._throttle_policy().server_error_retries:
            raise exc
        backoff_seconds = self._retry_delay(attempt)
        if wait_budget is not None and not wait_budget.allows(backoff_seconds):
            raise exc
        self._emit(
            "graph.request.retry",
            "Transport error, retrying request",
            {
                "method": method,
                "url": url,
                "error": type(exc).__name__,
                "attempt": attempt,
                "backoff_seconds": backoff_seconds,
                "reason": "transport_error",
            },
        )
        self._take_wait(wait_budget, backoff_seconds)

    def _over_wait_budget(
        self, wait_budget: _WaitBudget | None, seconds: float, *, method: str, url: str, attempt: int
    ) -> bool:
        if wait_budget is None or wait_budget.allows(seconds):
            return False
        self._emit(
            "graph.request.retry_budget_exhausted",
            "Retry wait would pass the retry-wait bound; not retrying",
            {
                "method": method,
                "url": url,
                "attempt": attempt,
                "backoff_seconds": seconds,
                "remaining_seconds": wait_budget.remaining,
                "mode": self.auth.throttle_mode,
            },
        )
        return True

    def _take_wait(self, wait_budget: _WaitBudget | None, seconds: float) -> None:
        self._sleep(seconds)
        if wait_budget is not None:
            wait_budget.take(seconds)

    def _follow_redirects(
        self, response: requests.Response, method: str, url: str, headers: dict[str, str]
    ) -> requests.Response:
        """Follow a redirect a read was answered with, hop by hop, and record each hop without its query.

        A hop on Graph keeps the bearer token. Any other hop must be an HTTPS URL on a Microsoft download host
        and is fetched without the token. Anything else is refused, and the hop is logged as host and path only
        because the query of a pre-authenticated download URL is a credential.
        """
        hops = 0
        current_url = url
        while response.status_code in _REDIRECT_STATUSES:
            location = response.headers.get("Location")
            if not location or method.upper() != "GET":
                return response
            hops += 1
            target = urljoin(current_url, location)
            parsed = urlparse(target)
            event = {
                "method": method,
                "status": response.status_code,
                "hop": hops,
                "from_path": urlparse(current_url).path,
                "host": parsed.hostname or "unknown",
                "path": parsed.path,
            }
            graph_hop = graph_host_url(target)
            if hops > _MAX_REDIRECTS or not (graph_hop or download_host_allowed(target)):
                self._emit("graph.request.redirect_refused", "Refused a redirect", event)
                raise GraphError(
                    f"Refusing to follow a redirect to {event['host']}; it is not a Microsoft download host.",
                    request=redacted_url(target),
                    error_code=REDIRECT_REFUSED,
                )
            self._emit("graph.request.redirect", "Following a redirect", event)
            hop_headers = (
                headers
                if graph_hop
                else {name: value for name, value in headers.items() if name.lower() != "authorization"}
            )
            safe: RequestException | None = None
            try:
                response = self.session.request(
                    "GET", target, headers=hop_headers, timeout=self.auth.timeout_seconds, allow_redirects=False
                )
            except RequestException as exc:  # noqa: BLE001
                self._emit(
                    "graph.request.exception",
                    "Graph redirect hop raised exception",
                    {"method": "GET", "url": redacted_url(target), "error": type(exc).__name__, "hop": hops},
                )
                # R158: the original text names the signed download URL (its query is a credential) and collectors
                # store str(exc). Re-raise a copy of the same exception type, so retries and classification are
                # unchanged, naming only the host and path and holding no request or response.
                safe = copy.copy(exc)
                safe.args = (f"Redirect hop to {event['host']}{event['path']} failed ({type(exc).__name__})",)
                safe.request = safe.response = None
                safe.__cause__ = safe.__context__ = None
            if safe is not None:
                # Raised outside the except block, so the original error does not ride along as hidden context.
                raise safe
            current_url = target
        return response

    def get_json(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> dict[str, Any]:
        url = path if full_url else f"{GRAPH_ROOT}{path}"
        if full_url:
            self._require_graph_url(url)
        response = self._request("GET", url, params=params)
        if response.status_code >= 400:
            payload: dict[str, Any]
            error_code: str | None = None
            reason = response.text
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if isinstance(payload, dict):
                error = payload.get("error")
                if isinstance(error, dict):
                    error_code = error.get("code")
                    reason = str(error.get("message") or reason)
                elif isinstance(error, str):
                    reason = error
            error_url = response.url if graph_host_url(response.url) else redacted_url(response.url)
            if not graph_host_url(response.url):
                reason, error_code = _off_graph_reason(response), None
            self._emit(
                "graph.response.error",
                "Graph endpoint returned error response",
                {
                    "url": error_url,
                    "status": response.status_code,
                    "error_code": error_code,
                },
            )
            raise GraphError(reason, status=response.status_code, request=error_url, error_code=error_code)
        body = response.json()
        if error_only_body(body):
            # An error object under a success status is a failed read, never an object without settings.
            error = body["error"]
            reason = str((error.get("message") or error.get("code")) if isinstance(error, dict) else error)
            raise GraphError(
                f"Graph answered HTTP {response.status_code} with an error object: {reason}",
                status=response.status_code, request=url, error_code=INCOMPLETE_EVIDENCE,
            )
        return body

    def get_content(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> str:
        url = path if full_url else f"{GRAPH_ROOT}{path}"
        if full_url:
            self._require_graph_url(url)
        response = self._request("GET", url, params=params)
        if response.status_code >= 400:
            if graph_host_url(response.url):
                raise GraphError(response.text, status=response.status_code, request=response.url)
            raise GraphError(_off_graph_reason(response), status=response.status_code, request=redacted_url(response.url))
        return response.text

    def _require_graph_url(self, url: Any) -> None:
        """Refuse to send the bearer token anywhere but Microsoft Graph, and never read a stopped list as complete."""
        if isinstance(url, str) and graph_host_url(url):
            return
        host = urlparse(str(url)).hostname or "unknown"
        self._emit(
            "graph.request.next_link_refused",
            "Refused a URL outside Microsoft Graph",
            {"host": host},
        )
        raise GraphError(
            f"Refusing to request {host}, which is not Microsoft Graph; the list is incomplete.",
            request=host,
            error_code=NEXT_LINK_REFUSED,
        )

    def iter_pages(self, path: str, params: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
        if self.max_pages is not None and (
            isinstance(self.max_pages, bool) or not isinstance(self.max_pages, int) or self.max_pages < 1
        ):
            raise ValueError("max_pages must be None or a positive integer")
        if path.startswith("http"):
            # An absolute first URL (a batch body's nextLink, a beta endpoint) gets the same host check as every later page.
            self._require_graph_url(path)
        page_url: str | None = path if path.startswith("http") else f"{GRAPH_ROOT}{path}"
        current_params = params
        visited: set[str] = set()
        page_count = 0
        while page_url:
            request_url = page_url
            if current_params:
                request_url += ("&" if "?" in request_url else "?") + urlencode(current_params, doseq=True)
            if request_url in visited or (self.max_pages is not None and page_count >= self.max_pages):
                reason = "Repeated Graph page link" if request_url in visited else "Graph page-count limit reached"
                raise GraphError(f"{reason}; evidence withheld because the list is incomplete.",
                                 error_code=INCOMPLETE_EVIDENCE)
            visited.add(request_url)
            page_count += 1
            payload = self.get_json(page_url, params=current_params, full_url=page_url.startswith("http"))
            if not isinstance(payload, dict):
                raise GraphError(f"Non-dict response from {page_url}", request=page_url)
            yield payload
            page_url = payload.get("@odata.nextLink")
            if page_url:
                self._require_graph_url(page_url)
            current_params = None

    def iter_items(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        result_limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        if result_limit is not None and result_limit <= 0:
            return
        yielded = 0
        for payload in self.iter_pages(path, params=params):
            values = payload.get("value")
            if not isinstance(values, list):
                # A page without its list is an unreadable answer, never an empty list.
                raise GraphError(f"Non-list page payload from {path}", request=path, error_code=INCOMPLETE_EVIDENCE)
            for row in values:
                yield row
                yielded += 1
                if result_limit is not None and yielded >= result_limit:
                    return

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        return list(self.iter_items(path, params=params))

    @staticmethod
    def _batch_request_url(path: str, params: dict[str, Any] | None = None) -> str:
        parsed = urlparse(path)
        batch_path = parsed.path or "/"
        parts = [item for item in batch_path.split("/") if item]
        if parts and parts[0] in {"v1.0", "beta"}:
            batch_path = "/" + "/".join(parts[1:])
        query_parts: list[str] = []
        if parsed.query:
            query_parts.append(parsed.query)
        if params:
            query_parts.append(urlencode(params, doseq=True))
        if query_parts:
            return f"{batch_path}?{'&'.join(part for part in query_parts if part)}"
        return batch_path

    def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """GET each request through ``$batch``, in chunks of ``GRAPH_BATCH_CHUNK_SIZE``; one result per request, in order.

        An item answered 429, 503 or 504 is re-sent alone (with the other failed items of its chunk) after its
        ``Retry-After``, or the throttle policy's back-off when it has none. The attempts are bounded like a single
        request (``rate_limit_retries`` for 429, ``server_error_retries`` for 503 and 504) and the total wait by
        ``max_retry_wait_seconds``, which the transport retries of the chunk's POSTs share. An item whose delay would
        pass the remaining wait, or whose re-send fails, is returned with ``retry_exhausted`` set; settled answers stay.
        A chunk whose first POST fails marks its own items as failed and leaves the other chunks alone. Their error code
        is ``BATCH_UNAVAILABLE`` only when batching itself failed, so that a throttled chunk is not sent again item by item.
        """
        if not requests:
            return []

        results: list[dict[str, Any]] = []
        for offset in range(0, len(requests), GRAPH_BATCH_CHUNK_SIZE):
            chunk = requests[offset : offset + GRAPH_BATCH_CHUNK_SIZE]
            batch_requests: list[dict[str, Any]] = []
            for index, request_spec in enumerate(chunk):
                method = str(request_spec.get("method", "GET")).upper()
                if method != "GET":
                    raise GraphError("Graph batch helper only supports GET requests.")
                path = request_spec.get("path")
                if not isinstance(path, str) or not path:
                    raise GraphError("Graph batch request requires a path.")
                batch_requests.append(
                    {
                        "id": str(index),
                        "method": "GET",
                        "url": self._batch_request_url(path, request_spec.get("params")),
                    }
                )
            results.extend(self._run_batch_chunk(chunk, batch_requests))
        return results

    def _run_batch_chunk(self, chunk: list[dict[str, Any]], batch_requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        policy = self._throttle_policy()
        budget = _WaitBudget(policy.max_retry_wait_seconds)
        entries: list[dict[str, Any]] = [{} for _ in chunk]
        paths = [item["url"] for item in batch_requests]
        held = set(self._wait_for_holds(paths, budget))
        for index, path in enumerate(paths):
            if path in held:
                entries[index] = {
                    "request": chunk[index], "status": 429, "body": {}, "error_code": THROTTLE_HOLD,
                    "error": self._hold_message(path), "retry_exhausted": True,
                }
        pending = [index for index, path in enumerate(paths) if path not in held]
        if not pending:
            return entries
        attempt = 0
        throttle_deadlines: dict[int, float] = {}
        while True:
            attempt += 1
            try:
                responses_by_id = self._post_batch([batch_requests[index] for index in pending], wait_budget=budget)
            except Exception as exc:  # noqa: BLE001
                if attempt == 1:
                    failure = self._batch_failure(exc)
                    for index in pending:
                        entries[index] = {"request": chunk[index], "body": {}, **failure}
                    self._emit(
                        "graph.batch.failed",
                        "A $batch request failed; its items were not read",
                        {"urls": [paths[index] for index in pending], "error": str(exc), "error_code": failure["error_code"]},
                    )
                    return entries
                # The re-send failed: the settled answers stay, and only the pending items become named gaps.
                for index in pending:
                    entries[index]["error"] = f"{entries[index].get('error') or ''} Retry request failed: {exc}".strip()
                self._emit(
                    "graph.batch.retry_failed",
                    "The re-sent $batch request failed; its items were not read",
                    {"attempt": attempt, "urls": [batch_requests[index]["url"] for index in pending], "error": str(exc)},
                )
                break
            received_at = self._monotonic()
            retry: list[int] = []
            for index in pending:
                entry = self._batch_entry(chunk[index], responses_by_id.get(str(index), _MISSING_BATCH_ITEM))
                if attempt > 1:
                    entry["attempts"] = attempt
                entries[index] = entry
                if entry["status"] in BATCH_RETRY_STATUSES:
                    delay = _retry_after_seconds(_header(entry.get("headers"), "Retry-After"))
                    if delay is not None and delay > 0:
                        throttle_deadlines[index] = received_at + delay
                if self._batch_item_retryable(entry["status"], attempt, policy):
                    retry.append(index)
            # Each item waits its own delay: one whose delay passes the remaining budget is left as a gap and does
            # not hold back the others, which are re-sent after the longest delay among them.
            delays = {
                index: self._retry_delay(attempt, retry_after=_header(entries[index].get("headers"), "Retry-After"))
                for index in retry
            }
            retry = [index for index in retry if budget.allows(delays[index])]
            if not retry:
                break
            wait = max(delays[index] for index in retry)
            self._emit(
                "graph.batch.retry",
                "Retrying throttled or unavailable $batch items",
                {
                    "attempt": attempt,
                    "item_count": len(retry),
                    "urls": [batch_requests[index]["url"] for index in retry],
                    "statuses": sorted({entries[index]["status"] for index in retry}),
                    "wait_seconds": wait,
                    "waited_seconds": budget.spent,
                    "mode": self.auth.throttle_mode,
                },
            )
            LOG.warning("Graph batch: %s items throttled or unavailable. Retry in %s seconds.", len(retry), wait)
            self._take_wait(budget, wait)
            pending = retry
        exhausted = [
            index for index, entry in enumerate(entries)
            if entry.get("status") in BATCH_RETRY_STATUSES and entry.get("error_code") != THROTTLE_HOLD
        ]
        now = self._monotonic()
        for index in exhausted:
            entry = entries[index]
            deadline = throttle_deadlines.get(index)
            if deadline is not None and deadline > now:
                self._remember_throttle_deadline(paths[index], deadline)
            entry["retry_exhausted"] = True
            entry["error"] = (
                f"Graph batch item still answered HTTP {entry['status']} after {entry.get('attempts', 1)} attempts"
                f" (retry bound of throttle mode '{self.auth.throttle_mode}'); not read. "
                + str(entry.get("error") or "")
            ).strip()
        if exhausted:
            self._emit(
                "graph.batch.retry_exhausted",
                "Throttled or unavailable $batch items were not read within the retry bound",
                {
                    "item_count": len(exhausted),
                    "urls": [batch_requests[index]["url"] for index in exhausted],
                    "statuses": sorted({entries[index]["status"] for index in exhausted}),
                    "attempts": attempt,
                    "waited_seconds": budget.spent,
                    "mode": self.auth.throttle_mode,
                },
            )
        return entries

    @staticmethod
    def _batch_failure(exc: Exception) -> dict[str, Any]:
        """The status and error of every item of a chunk whose POST failed."""
        # A reply that is not JSON raises a ValueError that is a RequestException too.
        if isinstance(exc, RequestException) and not isinstance(exc, ValueError):
            return {"status": 502, "error_code": "BatchTransportError", "error": f"The $batch request failed: {exc}"}
        status = exc.status if isinstance(exc, GraphError) else None
        code = exc.error_code if isinstance(exc, GraphError) else None
        no_token = code is not None and code.startswith("certificate_")
        if no_token or status in {401, 429} or (status is not None and status >= 500):
            failure = {"status": status, "error_code": code, "error": f"The $batch request failed: {exc}"}
            return {**failure, "retry_exhausted": True} if status in BATCH_RETRY_STATUSES else failure
        return {"status": status, "error_code": BATCH_UNAVAILABLE, "error": f"The $batch request got no usable answer: {exc}"}

    @staticmethod
    def _batch_item_retryable(status: Any, attempt: int, policy: ThrottlePolicy) -> bool:
        if status == 429:
            return attempt <= policy.rate_limit_retries
        if status in BATCH_RETRY_STATUSES:
            return attempt <= policy.server_error_retries
        return False

    def _post_batch(
        self, batch_requests: list[dict[str, Any]], *, wait_budget: _WaitBudget | None = None
    ) -> dict[str, dict[str, Any] | None]:
        response = self._request("POST", f"{GRAPH_ROOT}/$batch", wait_budget=wait_budget, json={"requests": batch_requests})
        if response.status_code >= 400:
            payload: Any
            error_code: str | None = None
            reason = response.text
            try:
                payload = response.json()
            except ValueError:
                payload = {}
            if isinstance(payload, dict):
                error = payload.get("error")
                if isinstance(error, dict):
                    error_code = error.get("code")
                    reason = str(error.get("message") or reason)
                elif isinstance(error, str):
                    reason = error
            raise GraphError(reason, status=response.status_code, request=response.url, error_code=error_code)

        payload = response.json()
        if not isinstance(payload, dict):
            raise GraphError("Graph batch returned a non-dict payload.", request=response.url)
        responses = payload.get("responses")
        if not isinstance(responses, list):
            raise GraphError("Graph batch returned no responses array.", request=response.url)

        responses_by_id: dict[str, dict[str, Any] | None] = {}
        for response_item in responses:
            if isinstance(response_item, dict):
                response_id = response_item.get("id")
                if response_id is not None:
                    response_id = str(response_id)
                    responses_by_id[response_id] = None if response_id in responses_by_id else response_item
        return responses_by_id

    @staticmethod
    def _batch_entry(request_spec: dict[str, Any], response_item: Any) -> dict[str, Any]:
        if response_item is None:
            return {
                "request": request_spec,
                "status": 502,
                "body": {},
                "error_code": INCOMPLETE_EVIDENCE,
                "error": "Graph batch returned multiple entries for one request; evidence withheld.",
            }
        if not isinstance(response_item, dict):
            return {
                "request": request_spec,
                "status": 502,
                "body": {},
                "error_code": "BatchMissingResponse",
                "error": "Graph batch response was missing an entry.",
            }
        status = response_item.get("status")
        body = response_item.get("body")
        entry: dict[str, Any] = {
            "request": request_spec,
            "status": status if isinstance(status, int) else 0,
            "body": body,
        }
        headers = response_item.get("headers")
        if isinstance(headers, dict) and headers:
            entry["headers"] = headers
        if isinstance(body, dict):
            error = body.get("error")
            if isinstance(error, dict):
                error_code = error.get("code")
                error_message = error.get("message")
                if error_code is not None:
                    entry["error_code"] = error_code
                if error_message is not None:
                    entry["error"] = str(error_message)
            elif isinstance(error, str):
                entry["error"] = error
        return entry


def _header(headers: Any, name: str) -> str | None:
    """A header of a ``$batch`` item, matched without regard to case."""
    if not isinstance(headers, dict):
        return None
    for key, value in headers.items():
        if str(key).casefold() == name.casefold():
            return str(value)
    return None
