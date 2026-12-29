"""DNS-over-HTTPS lookups and email-auth record parsers.

Used by the dns_posture collector to evaluate SPF, DKIM, DMARC, MTA-STS, TLS-RPT
(RFC 8460, https://datatracker.ietf.org/doc/html/rfc8460), and BIMI records for verified tenant domains without depending on system DNS resolvers.
"""
from __future__ import annotations

import contextvars
import ipaddress
import logging
import os
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple, Protocol
from urllib.parse import unquote, urlsplit

from .graph import token_only_session

DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DEFAULT_TIMEOUT_SECONDS = 5.0
# Review R164: a customer that cannot send domain names to Cloudflare names its own DoH (JSON API) resolver.
DOH_ENDPOINT_ENV = "AUDITEX_DOH_ENDPOINT"
DNS_POSTURE_COLLECTORS = frozenset({"dns_posture", "google_dns_posture"})


# Every character an RFC 3986 URL may carry. Anything else (a backslash, a space, a control or non-ASCII character)
# is read differently by Requests (urllib3) and urllib.parse, so the host shown could differ from the host asked.
_URL_CHARACTERS = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+")
_HOST_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_BRACKETED_HOST_PORT = re.compile(r"\[[^\]]+\](?::[0-9]+)?")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ResolverAddress(NamedTuple):
    """The parts of a resolver URL that may be shown: never its user info, path, query or fragment (review R164)."""

    scheme: str
    host: str          # a DNS name in lower case, an IPv4 address or a bracketed IPv6 address
    port: int | None   # None for the scheme's default port

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}{f':{self.port}' if self.port is not None else ''}"

    @property
    def host_port(self) -> str:
        return self.host if self.port is None else f"{self.host}:{self.port}"


def _display_host(host: str) -> str | None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if address.version == 6 and address.scope_id is not None:
            return None
        return f"[{address.compressed}]" if address.version == 6 else address.compressed
    name = host.lower().rstrip(".")
    if not name or len(name) > 253 or not all(_HOST_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name


def doh_resolver_address(endpoint: object) -> ResolverAddress | None:
    """The safe display parts of a resolver URL, or None when the value is not an http(s) URL with a plain host.

    The one parser every place that shows or stores a resolver goes through: the run notices, data-handling.json,
    DohClient errors, both providers' coverage rows and gap reasons.
    """
    address = _display_url_address(endpoint)
    return address if address and address.scheme in _DEFAULT_PORTS else None


def _display_url_address(endpoint: object) -> ResolverAddress | None:
    text = str(endpoint or "").strip()
    if not _URL_CHARACTERS.fullmatch(text):
        return None
    try:
        parts = urlsplit(text)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not scheme or not host:
        return None
    netloc_host = parts.netloc.rpartition("@")[2]
    # An IPv6 address only between brackets: "https://2001:db8::53:8443" is not a host and port.
    if (":" in host or netloc_host.startswith("[")) and not _BRACKETED_HOST_PORT.fullmatch(netloc_host):
        return None
    shown = _display_host(host)
    if shown is None:
        return None
    return ResolverAddress(scheme, shown, None if port == _DEFAULT_PORTS.get(scheme) else port)


def doh_resolver_display(endpoint: object) -> str | None:
    """``scheme://host[:port]`` of a resolver URL (IPv6 bracketed, the default port left out), or None."""
    address = doh_resolver_address(endpoint)
    return address.origin if address else None


def resolve_doh_endpoint(value: str | None = None, environ: Mapping[str, str] | None = None) -> str:
    """The DoH resolver for this run: an explicit option, else ``AUDITEX_DOH_ENDPOINT``, else Cloudflare.

    Only a plain ``https://host/path`` URL is accepted: no other scheme, no user name or password, no query and no
    fragment, and nothing that Requests would read as a different host from the one Auditex shows.
    The error never repeats the value, which may carry a token.
    """
    chosen = value
    if chosen is None:
        chosen = (os.environ if environ is None else environ).get(DOH_ENDPOINT_ENV)
        if chosen is None or not chosen.strip():
            return DEFAULT_DOH_ENDPOINT                      # an unset or blank variable means the default
    text = chosen.strip()
    address = doh_resolver_address(text)
    netloc = urlsplit(text).netloc if address else ""
    # No query string either: the client adds its own parameters, and a token there would reach error messages.
    if address is None or address.scheme != "https" or "@" in netloc or "?" in text or "#" in text:
        raise ValueError("The DNS-over-HTTPS endpoint must be a plain https:// URL with a host and path "
                         f"(option or {DOH_ENDPOINT_ENV}); no other scheme, credentials, query or fragment.")
    return text


def doh_resolver_disclosure(endpoint: str) -> str:
    """Notice wording for the resolver that receives the tenant's domain names.

    A configured resolver is named by its host (and a port that is not the default) alone: its path can hold an
    account token (review R164).
    """
    if endpoint == DEFAULT_DOH_ENDPOINT:
        return f"the public Cloudflare DNS-over-HTTPS resolver ({DEFAULT_DOH_ENDPOINT})"
    address = doh_resolver_address(endpoint)
    return f"the configured DNS-over-HTTPS resolver at {address.host_port if address else 'a host that is not shown'}"


_DIAGNOSTIC_URL = re.compile(
    r'(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)|(?<![\w/])(?:/(?!/)|\?|(?<!:)//))[^\s"<>]+'
)
# Only a URL with no path, query or fragment can have trailing prose punctuation restored.
_PUNCTUATED_ORIGIN = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#\[\]]*\[[^\]/?#]+\][^/?#\[\]]*?|[^/?#\[\]]+?))([.,;:)}'\]]+)"
)
_DIAGNOSTIC_FIELD = re.compile(r"(?:(?:error(?:_class)?|message|reason|diagnostic)s?|query_result)$", re.IGNORECASE)


def safe_resolver_diagnostic(text: object) -> str:
    """Keep diagnostic prose and URL origins. Withhold relative request targets from legacy transport errors."""
    value = str(text or "")

    def replace(match: re.Match[str]) -> str:
        if match.group("scheme") is None:
            # Consume the entire target, including any URL-like text inside it.
            return "[request target withheld]"
        token = match.group()
        address = _display_url_address(token)
        punctuation = _PUNCTUATED_ORIGIN.fullmatch(token)
        if punctuation and (address is None or punctuation[2] == "."):
            bare = _display_url_address(punctuation[1])
            if bare:
                return bare.origin + punctuation[2]
        return address.origin if address else "[URL withheld]"

    cleaned = _DIAGNOSTIC_URL.sub(replace, value)
    if "://" in value and "@" in cleaned:
        # A space or quote in userinfo makes the URL boundaries ambiguous.
        return "[DNS diagnostic withheld]"
    return cleaned


def sanitise_resolver_fields(value: Any, *, dns: bool = False, diagnostic: bool = False) -> Any:
    """Scrub DNS diagnostic fields at any depth when reading replay data, including failures without a class."""
    if isinstance(value, list):
        return [sanitise_resolver_fields(item, dns=dns, diagnostic=diagnostic) for item in value]
    if isinstance(value, str) and diagnostic:
        return safe_resolver_diagnostic(value)
    if not isinstance(value, Mapping):
        return value
    dns = dns or value.get("error_class") == "dns_resolver_error"
    cleaned: dict[Any, Any] = {}
    for key, item in value.items():
        if key == "doh_endpoint" and item:
            cleaned[key] = doh_resolver_display(item)
        else:
            cleaned[key] = sanitise_resolver_fields(
                item,
                dns=dns or key in DNS_POSTURE_COLLECTORS,
                diagnostic=diagnostic or key == "resolver_error" or (dns and bool(_DIAGNOSTIC_FIELD.search(str(key)))),
            )
    return cleaned


# Requests and urllib3 log each request target (the resolver's path, which can hold a token, and the query) at DEBUG,
# and urllib3 names the URL in its retry and redirect lines. While a DoH request runs, their records are dropped.
_DOH_REQUEST_ACTIVE: contextvars.ContextVar[bool] = contextvars.ContextVar("auditex_doh_request", default=False)
_TRANSPORT_LOGGER_PREFIXES = ("urllib3", "requests")


class _DohTransportLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _DOH_REQUEST_ACTIVE.get()


_DOH_TRANSPORT_LOG_FILTER = _DohTransportLogFilter()


def _guard_transport_loggers() -> None:
    """Attach the filter to every transport logger, including any created since the last request."""
    names = {"urllib3", "urllib3.connectionpool", "urllib3.connection", "urllib3.poolmanager", "urllib3.response",
             "urllib3.util.retry", "requests"}
    names.update(name for name in list(logging.root.manager.loggerDict)
                 if name.split(".", 1)[0] in _TRANSPORT_LOGGER_PREFIXES)
    for name in names:
        logger = logging.getLogger(name)
        if _DOH_TRANSPORT_LOG_FILTER not in logger.filters:
            logger.addFilter(_DOH_TRANSPORT_LOG_FILTER)


def _transport_detail(exc: BaseException) -> str:
    """A bounded description of a failed DoH request: the HTTP status or the error class, never the library text,
    which can repeat the resolver URL and so a token in its path."""
    response = getattr(exc, "response", None)
    status = getattr(response, "status_code", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return f"HTTP {status}"
    return f"request failed: {type(exc).__name__}"


# DNS response codes. NOERROR with no answer and NXDOMAIN are definite statements that the record is absent; every
# other code (SERVFAIL, REFUSED, FORMERR, NOTIMP and so on) means the resolver did not answer the question.
_RCODE_NOERROR = 0
_RCODE_NXDOMAIN = 3
_ABSENT_RCODES = frozenset({_RCODE_NOERROR, _RCODE_NXDOMAIN})
_RCODE_NAMES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}


class DohError(RuntimeError):
    """Raised when a DoH query cannot be completed."""

    def __init__(self, message: str = "DNS-over-HTTPS query failed") -> None:
        super().__init__(safe_resolver_diagnostic(message))


class DnsAnswer(NamedTuple):
    records: list[str]
    outcome: str  # answers, empty or nxdomain
    record_types: tuple[int | None, ...] = ()  # aligned with records, when supplied by the resolver


class DnsResolver(Protocol):
    def query(self, name: str, record_type: str) -> list[str]: ...


@dataclass
class DohClient:
    """Minimal DNS-over-HTTPS client returning record data strings."""

    session: Any = field(default_factory=token_only_session)
    endpoint: str = field(default_factory=resolve_doh_endpoint, repr=False)  # the path can hold a token
    timeout: float = DEFAULT_TIMEOUT_SECONDS

    def query(self, name: str, record_type: str) -> list[str]:
        return self.query_detailed(name, record_type).records

    def _origin(self) -> str:
        return doh_resolver_display(self.endpoint) or "the DNS-over-HTTPS resolver"

    def query_detailed(self, name: str, record_type: str) -> DnsAnswer:
        # The full URL lives only in the request itself: no transport logger records it meanwhile.
        _guard_transport_loggers()
        quiet = _DOH_REQUEST_ACTIVE.set(True)
        try:
            response = self.session.get(
                self.endpoint,
                params={"name": name, "type": record_type},
                headers={"accept": "application/dns-json"},
                timeout=self.timeout,
            )
            response.raise_for_status()
            payload = response.json()
        except Exception as exc:  # noqa: BLE001
            # Bot review wave 2 item 13: the library text can carry the endpoint URL, so only the resolver's origin
            # and a bounded detail are kept.
            raise DohError(f"DoH query failed for {record_type} {name} at {self._origin()} "
                           f"({_transport_detail(exc)})") from None
        finally:
            _DOH_REQUEST_ACTIVE.reset(quiet)
        if not isinstance(payload, dict):
            raise DohError(f"DoH response from {self._origin()} was not an object for {record_type} {name}")
        # A response with no ``Status`` (or one that is not a whole number) is not a statement about the record: only an
        # explicit NOERROR or NXDOMAIN says "absent".
        status = payload.get("Status")
        try:
            if status is None or isinstance(status, bool) or (isinstance(status, float) and not status.is_integer()):
                raise ValueError("no status")
            rcode = int(status)
        except (TypeError, ValueError):
            raise DohError(f"DoH response from {self._origin()} carried no usable status for {record_type} {name}") from None
        truncated = payload.get("TC")
        if truncated is not None and not isinstance(truncated, bool):
            raise DohError(f"DoH response from {self._origin()} carried no usable truncation flag for {record_type} {name}")
        if truncated:
            # The resolver cut the answer short: records may be missing from it, so nothing can be called absent.
            raise DohError(f"DoH response from {self._origin()} was truncated (TC) for {record_type} {name}")
        if rcode not in _ABSENT_RCODES:
            # SERVFAIL (2), REFUSED (5) and the other failure codes say the resolver could not answer; they
            # are not evidence that the record does not exist, so the domain reads unknown, never "missing".
            raise DohError(f"DoH resolver at {self._origin()} could not answer {record_type} {name}: "
                           f"{_RCODE_NAMES.get(rcode, f'rcode {rcode}')}")
        answer = payload.get("Answer") or []
        records: list[str] = []
        record_types: list[int | None] = []
        for entry in answer:
            if not isinstance(entry, dict):
                continue
            data = entry.get("data")
            if not isinstance(data, str):
                continue
            records.append(_decode_txt(data))
            record_types.append(entry.get("type"))
        outcome = "nxdomain" if rcode == _RCODE_NXDOMAIN else "answers" if records else "empty"
        return DnsAnswer(records, outcome,
                         tuple(record_types) if any(t is not None for t in record_types) else ())


def _decode_txt(data: str) -> str:
    """Strip the surrounding quotes used by DoH and concatenate multi-string TXT records."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data)
    if parts:
        return "".join(parts)
    return data.strip().strip('"')


def _ask(resolver: DnsResolver, name: str) -> DnsAnswer:
    return _ask_type(resolver, name, "TXT")


def _ask_type(resolver: DnsResolver, name: str, record_type: str) -> DnsAnswer:
    detailed = getattr(resolver, "query_detailed", None)
    if detailed is not None:
        return detailed(name, record_type)
    records = resolver.query(name, record_type)
    return DnsAnswer(records, "answers" if records else "empty")


def _record_ask(resolver: DnsResolver, name: str) -> DnsAnswer:
    """Retry a record question once; a second resolver failure still propagates."""
    try:
        return _ask(resolver, name)
    except DohError:
        return _ask(resolver, name)


class CachingResolver:
    """Share successful answers between posture and raw records; never cache DohError."""

    def __init__(self, resolver: DnsResolver):
        self.resolver = resolver
        self.cache: dict[tuple[str, str], DnsAnswer] = {}

    def query(self, name: str, record_type: str) -> list[str]:
        return self.query_detailed(name, record_type).records

    def query_detailed(self, name: str, record_type: str) -> DnsAnswer:
        key = (name, record_type)
        if key not in self.cache:
            answer = _ask_type(self.resolver, name, record_type)
            self.cache[key] = answer._replace(records=list(answer.records))
        answer = self.cache[key]
        return answer._replace(records=list(answer.records))


def is_coexistence_domain(domain: str) -> bool:
    """Infer ScubaGear's IsCoexistenceDomain from the .mail.onmicrosoft.com suffix.

    Graph domains do not carry the Exchange coexistence property (SG-P:594-599).
    """
    return domain.lower().endswith(".mail.onmicrosoft.com")


def _dns_log(name: str, answer: DnsAnswer) -> dict[str, Any]:
    # SG-P:429-463: successful DoH log shape, including the NXDOMAIN distinction.
    result = ("Query returned NXDomain" if answer.outcome == "nxdomain"
              else f"Query returned {len(answer.records)} txt records")
    return {"query_name": name, "query_method": "DoH", "query_result": result,
            "query_answers": answer.records}


def _dmarc_log(name: str, answer: DnsAnswer) -> dict[str, Any]:
    """The step's log line plus its outcome (answers, empty or nxdomain), which the DMARC value rule reads.

    A step the resolver failed on or timed out on raises ``DohError`` and never reaches an entry, so an entry's outcomes
    are all answered steps.
    """
    return {**_dns_log(name, answer), "outcome": answer.outcome}


def spf_fails_unapproved_senders(record: str) -> bool:
    """RFC 7208 terms of one ``v=spf1`` record: the first ``all`` mechanism decides (``-all`` or ``~all``), and only a
    record without one is judged by its ``redirect=`` modifier (section 6.1: redirect is ignored beside ``all``).

    Divergence from SG-P:520-545, which tests raw substrings, so ``?all`` or ``+all`` beside a ``redirect`` or an
    ``include:`` name holding "redirect" or "-all" passed (review R102). Names are case-insensitive (section 4.6.1).
    """
    for term in record.split()[1:]:
        qualifier = term[0] if term[0] in "+-~?" else ""
        if term[len(qualifier):].lower() == "all":
            return qualifier in ("-", "~")
    return any(term.lower().startswith("redirect=") for term in record.split()[1:])


def scuba_spf_record(domain: str, resolver: DnsResolver) -> dict[str, Any]:
    answer = _record_ask(resolver, domain)
    # SG-P:520-545: case-sensitive prefix check, all TXT answers retained; compliance is tokenised (R102).
    spf = [r for r in answer.records if r.startswith("v=spf1 ")]
    # Divergence beside R102: ScubaGear passes a domain when any of its records does. More than one v=spf1 record (in any
    # case) is a permanent error at every receiver (RFC 7208 section 4.5), so none of them protects the domain.
    several = sum(1 for r in answer.records if _SPF_RECORD_START.match(r)) > 1
    compliant = not several and any(spf_fails_unapproved_senders(r) for r in spf)
    if compliant:
        message = "SPF record found."
    elif spf and several:
        message = "More than one SPF record found, so receivers apply none of them."
    elif spf:
        message = "SPF record found, but it does not fail unapproved senders or redirect to one that does."
    elif answer.records:
        message = "Domain name exists but no SPF records returned."
    # SG-P:547-560: resolver failures propagate rather than become an SPF result.
    elif answer.outcome == "nxdomain":
        message = "Domain does not exist."
    else:
        message = "Domain name exists but no answers returned."
    return {"domain": domain, "compliant": compliant, "message": message,
            "rdata": answer.records, "log": [_dns_log(domain, answer)]}


def scuba_dkim_record(domain: str, resolver: DnsResolver) -> dict[str, Any] | None:
    if is_coexistence_domain(domain):
        return None
    # SG-P:601-629: try four selectors in order; the first string answer wins.
    dashed = domain.replace(".", "-")
    selectors = ("selector1", "selector2", f"selector1-{dashed}", f"selector2-{dashed}")
    log = []
    for selector in selectors:
        name = f"{selector}._domainkey.{domain}"
        answer = _record_ask(resolver, name)
        # SG-P:297-303: traditional DNS keeps TXT strings, not CNAME targets.
        # With NOERROR and no TXT, DoH fallback retains CNAME data and stops the walk.
        if answer.record_types:
            records = [r for r, kind in zip(answer.records, answer.record_types, strict=False) if kind != 5]
            if records:
                answer = DnsAnswer(records, answer.outcome)
            elif answer.outcome == "nxdomain":
                # RFC 6604 permits NXDOMAIN with a CNAME to a missing target;
                # inferred, not observed live. SG-P:450-459 adds no answers, so walk on.
                answer = DnsAnswer([], "nxdomain")
        log.append(_dns_log(name, answer))
        if answer.records:
            break
    return {"domain": domain, "rdata": answer.records, "log": log}


def _valid_dmarc(records: list[str]) -> list[str]:
    # PowerShell -match is case-insensitive (SG-P:674,730).
    return [r for r in records if re.match(r"^v=DMARC1", r, re.IGNORECASE)]


def _dmarc_walk(domain: str, resolver: DnsResolver, log: list[dict[str, Any]]) -> tuple[list[str], str | None]:
    """SG-P:698-765: RFC 9989 parent walk after the author query, at most eight total. Returns the selected record, if
    any, and the name whose answer it came from."""
    author = [label for label in domain.split(".") if label]
    labels = author[:]
    queries = 1
    selected: list[str] = []
    source = policy_domain = None
    while len(labels) > 1 and queries < 8:
        # SG-P:707-716: long names jump to seven labels, otherwise remove one.
        labels = labels[-7:] if len(labels) >= 8 else labels[1:]
        parent = ".".join(labels)
        name = f"_dmarc.{parent}"
        answer = _record_ask(resolver, name)
        queries += 1
        log.append(_dmarc_log(name, answer))
        valid = _valid_dmarc(answer.records)
        # SG-P:724-730: zero or multiple valid answers do not end discovery.
        if len(valid) != 1:
            continue
        if re.search(r"psd=y\b", valid[0], re.IGNORECASE):
            # SG-P:739-755: prefer the policy exactly one label below the PSD.
            start = len(author) - len(labels) - 1
            organisational = ".".join(author[start:]) if start >= 0 else None
            return (selected, source) if policy_domain == organisational else (valid, name)
        selected, source, policy_domain = valid, name, parent
        # SG-P:758-764: psd=n declares the organisational boundary itself.
        if re.search(r"psd=n\b", valid[0], re.IGNORECASE):
            break
    return selected, source


def scuba_dmarc_record(domain: str, resolver: DnsResolver) -> dict[str, Any] | None:
    # SG-P:661-665: coexistence domains cannot publish custom DMARC records.
    if is_coexistence_domain(domain):
        return None
    name = f"_dmarc.{domain}"
    answer = _record_ask(resolver, name)
    log = [_dmarc_log(name, answer)]
    valid = _valid_dmarc(answer.records)
    # SG-P:674-696: only one author policy wins; other TXT does not block parents.
    records = valid if len(valid) == 1 else _dmarc_walk(domain, resolver, log)[0]
    return {"domain": domain, "rdata": records, "log": log}


def dmarc_with_tree_walk(domain: str, resolver: DnsResolver) -> dict[str, Any]:
    """Google's DMARC record selection (ScubaGoggles v1.1.0, provider.py:445-569)."""
    def read(name: str) -> tuple[list[str], dict[str, str]]:
        records = resolver.query(name, "TXT")
        if not isinstance(records, list) or any(not isinstance(record, str) for record in records):
            raise DohError("Unreadable DNS TXT answers")
        candidates = []
        for record in records:
            text = re.sub(r"[ \t]*([=;])[ \t]*", r"\1", record)
            if text == "v=DMARC1" or text.startswith("v=DMARC1;"):
                candidates.append(text)
        tags: dict[str, str] = {}
        if len(candidates) == 1:
            for tag in filter(None, candidates[0].split(";")):
                if tag.count("=") != 1:
                    return records, {}
                key, value = tag.split("=")
                if key in tags:
                    return records, {}
                tags[key] = value
        return records, tags

    author = name = f"_dmarc.{domain}"
    author_records, tags = read(author)
    records = author_records
    if not tags:
        labels = domain.split(".")
        # If the walk selects no policy, leave the author's TXT answers for the RFC value rules.
        selected_name, selected_records = author, author_records
        previous_name, previous_records, previous_tags = author, records, tags
        for offset in range(max(1, len(labels) - 7), len(labels)):
            name = "_dmarc." + ".".join(labels[offset:])
            records, tags = read(name)
            if tags:
                selected_name, selected_records = name, records
            if tags.get("psd") == "n":
                break
            if tags.get("psd") == "y":
                if previous_tags:
                    selected_name, selected_records = previous_name, previous_records
                break
            previous_name, previous_records, previous_tags = name, records, tags
        name, records = selected_name, selected_records
    summary = _summarize_dmarc(records)
    # Google passes over a record of the domain itself that it cannot read (a tag given twice, a tag without a value, a
    # second record) and takes the parent's. Receivers need not do so: the parent's policy does not show what applies.
    own = _summarize_dmarc(author_records) if name != author else {}
    skipped = {"own_record_skipped": True} if own.get("present") or own.get("multiple_records") else {}
    return {**summary, "query_name": name, "inherited": name != author, **skipped, "records": records}


_SPF_RECORD_START = re.compile(r"v=spf1(?: |$)", re.IGNORECASE)


def parse_spf(record: str) -> dict[str, Any] | None:
    # RFC 7208 section 4.5: a record begins with exactly "v=spf1", ended by a space or the end of the record. Receivers
    # discard anything else ("v=spf1include:...", "v=spf10", a leading space), so it protects no domain.
    if not _SPF_RECORD_START.match(record):
        return None
    tokens = record.split()
    mechanisms = [token for token in tokens[1:] if not token.lower().startswith("v=")]
    all_qualifier = None
    for token in mechanisms:
        # The first term that is exactly an all mechanism with at most one qualifier, as spf_fails_unapproved_senders
        # reads it; a name merely ending in "all" (include:spf.examplemall) is not one.
        qualifier = token[0] if token[0] in "+-~?" else ""
        if token[len(qualifier):].lower() == "all":
            all_qualifier = qualifier or "+"
            break
    return {
        "version": "spf1",
        "mechanisms": mechanisms,
        "all_qualifier": all_qualifier,
        "raw": record,
    }


def parse_dmarc(record: str) -> dict[str, Any] | None:
    text = record.strip()
    # RFC 7489 section 6.4: a record begins with the version tag, which may have whitespace around its "=" ("v = DMARC1");
    # a v=DMARC1 later in the string does not make it a record.
    if not _DMARC_RECORD_START.match(record):
        return None
    tags = _split_semicolon_tags(text)
    duplicates = _duplicate_dmarc_tags(text)
    pct_raw = tags.get("pct")
    pct: int | None
    try:
        pct = None if "pct" in duplicates else int(pct_raw) if pct_raw is not None else 100
    except (TypeError, ValueError):
        pct = None
    # Of two address lists neither is the one that counts, so none is recorded.
    aggregate = None if "rua" in duplicates else _split_csv(tags.get("rua"))
    forensic = None if "ruf" in duplicates else _split_csv(tags.get("ruf"))
    aggregate_invalid = None if aggregate is None else [uri for uri in aggregate if not _is_valid_dmarc_uri(uri)]
    forensic_invalid = None if forensic is None else [uri for uri in forensic if not _is_valid_dmarc_uri(uri)]
    return {
        "version": "DMARC1",
        "policy": tags.get("p"),
        "subdomain_policy": tags.get("sp"),
        "pct": pct,
        "aggregate_addresses": aggregate,
        "aggregate_addresses_invalid": aggregate_invalid,
        "forensic_addresses": forensic,
        "forensic_addresses_invalid": forensic_invalid,
        "duplicate_tags": duplicates,
        "raw": record,
    }


# The DMARC tags that a rule reads. Only these are ever named as duplicated: any other tag is the domain's own text.
DMARC_RULE_TAGS = ("p", "sp", "pct", "rua", "ruf")


def _duplicate_dmarc_tags(text: str) -> list[str]:
    """The rule tags given more than once. RFC 7489 does not say which value a receiver uses, so none of them is one."""
    names = [chunk.split("=", 1)[0].strip().lower() for chunk in text.split(";") if "=" in chunk]
    return [tag for tag in DMARC_RULE_TAGS if names.count(tag) > 1]


def parse_mta_sts(record: str) -> dict[str, Any] | None:
    """Parse an MTA-STS TXT record (RFC 8461 section 3.1), which begins with the exact text ``v=STSv1``."""
    text = record.strip()
    if not _MTA_STS_RECORD_START.match(text):
        return None
    tags = _split_semicolon_tags(text)
    return {
        "version": "STSv1",
        "id": tags.get("id"),
        "raw": record,
    }


def parse_tls_rpt(record: str) -> dict[str, Any] | None:
    """Parse an SMTP TLS Reporting record (RFC 8460 section 3) published at ``_smtp._tls.<domain>``."""
    text = record.strip()
    if not _TLS_RPT_RECORD_START.match(text):
        return None
    tags = _split_semicolon_tags(text)
    return {
        "version": "TLSRPTv1",
        "rua": _split_csv(tags.get("rua")),
        "raw": record,
    }


def parse_bimi(record: str) -> dict[str, Any] | None:
    text = record.strip()
    if "v=bimi1" not in text.lower():
        return None
    tags = _split_semicolon_tags(text)
    logo_url = tags.get("l")
    authority_url = tags.get("a")
    return {
        "version": "BIMI1",
        "logo_url": logo_url,
        "authority_url": authority_url,
        "logo_url_is_https": _is_https_url(logo_url) if logo_url is not None else False,
        "authority_url_is_https": _is_https_url(authority_url) if authority_url is not None else None,
        "raw": record,
    }


def _is_valid_dmarc_uri(uri: str) -> bool:
    """Permissive validator for DMARC ``rua=``/``ruf=`` URIs (RFC 7489 §6.4).

    Accepts ``mailto:`` URIs with an ``@`` in the local-part/host, and ``https://`` URLs.
    Rejects bare addresses (no ``mailto:`` scheme), ``http://`` (mixed-content / clear-text),
    and obviously malformed mailto entries (no ``@``).
    """
    s = uri.strip()
    if not s:
        return False
    if s.lower().startswith("mailto:"):
        return "@" in s[len("mailto:") :]
    if s.lower().startswith("https://"):
        return True
    return False


def _is_https_url(url: str) -> bool:
    return bool(url) and url.lower().startswith("https://")


def _split_semicolon_tags(text: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for chunk in text.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        key, value = chunk.split("=", 1)
        tags[key.strip().lower()] = value.strip()
    return tags


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def is_microsoft_managed_domain(domain: str) -> bool:
    return domain.lower().endswith(".onmicrosoft.com")


def judged_record_sections(record: Mapping[str, Any]) -> frozenset[str]:
    """The record sections of a normalised DNS posture record that the rules judge.

    Every section of a domain of the customer's own. For a ``*.onmicrosoft.com`` domain SPF and DMARC: anyone can send
    mail in its name, and an administrator can publish its DMARC record in the Microsoft 365 admin center, so the value
    rules of ``auditex assess`` judge it too. Microsoft runs its DKIM keys and the other records. A coexistence domain
    (``*.mail.onmicrosoft.com``) cannot publish a DMARC record.
    """
    if not record.get("managed_by_microsoft"):
        return frozenset(DNS_RECORD_SECTIONS)
    if record.get("email_service") is False:
        return frozenset()  # not a mail domain: Exchange does not accept mail for it, and assess leaves it out
    domain = str(record.get("domain") or record.get("id") or "")
    return frozenset({"spf"}) if is_coexistence_domain(domain) else frozenset({"spf", "dmarc"})


def collect_domain_posture(
    domain: str,
    resolver: DnsResolver,
    *,
    dkim_selectors: Iterable[str] = ("selector1", "selector2"),
    dkim_fallback_selectors: Iterable[str] = (),
) -> dict[str, Any]:
    """Resolve and assess email-auth records for a single domain.

    The DKIM probe is tiered: primary ``dkim_selectors`` are queried first
    (Microsoft 365 defaults ``selector1``/``selector2`` in the typical case),
    and ``dkim_fallback_selectors`` are only queried when no primary selector
    resolves. This avoids extra DoH traffic on tenants that are correctly
    using the M365 defaults.

    Each record section is read on its own, with one retry. A section whose lookup failed stays unknown and is named in
    ``unresolved_records``, ``resolver_error`` holds the first failure, and the other sections keep their answers.
    """
    primary = tuple(dkim_selectors)
    fallback = tuple(dkim_fallback_selectors)
    all_probed = list(primary) + [s for s in fallback if s not in primary]

    posture: dict[str, Any] = {
        "domain": domain,
        "managed_by_microsoft": is_microsoft_managed_domain(domain),
        "resolver_error": None,
        **unknown_posture(all_probed),
    }

    def ask(name: str) -> list[str]:
        return _record_ask(resolver, name).records

    lookups: dict[str, Callable[[], dict[str, Any]]] = {
        "spf": lambda: _summarize_spf(ask(domain)),
        "dmarc": lambda: _dmarc_or_inherited(domain, ask(f"_dmarc.{domain}"), resolver),
        "mta_sts": lambda: _summarize_mta_sts(ask(f"_mta-sts.{domain}")),
        "tls_rpt": lambda: _summarize_tls_rpt(ask(f"_smtp._tls.{domain}")),
        "bimi": lambda: _summarize_bimi(ask(f"default._bimi.{domain}")),
        "dkim": lambda: _probe_dkim(ask, domain, primary, fallback),
    }
    unresolved: list[str] = []
    for section, lookup in lookups.items():
        # A domain whose SPF and DMARC questions both failed is not answered at all: do not wait for every other time-out.
        if unresolved[:2] != ["spf", "dmarc"]:
            try:
                posture[section] = lookup()
                continue
            except DohError as exc:
                posture["resolver_error"] = posture["resolver_error"] or safe_resolver_diagnostic(exc)
        unresolved.append(section)
    if unresolved:
        posture["unresolved_records"] = unresolved
    return posture


def _dmarc_or_inherited(domain: str, records: list[str], resolver: DnsResolver) -> dict[str, Any]:
    """The domain's own DMARC record, else the parent's, which receivers apply to a domain that publishes none."""
    own = _summarize_dmarc(records)
    if own["present"] or own.get("multiple_records") or own.get("record_invalid") or is_coexistence_domain(domain):
        return own
    selected, source = _dmarc_walk(domain, resolver, [])
    parent = _summarize_dmarc(selected)
    if not parent["present"]:
        return own
    return {**parent, "inherited": True, "query_name": source}


def _probe_dkim(
    ask: Callable[[str], list[str]], domain: str, primary: tuple[str, ...], fallback: tuple[str, ...]
) -> dict[str, Any]:
    """The DKIM section. A selector that could not be read leaves the section unknown unless another one has a key."""
    results: dict[str, dict[str, Any] | None] = {}
    failed: dict[str, DohError] = {}
    for tier in (primary, fallback):
        for selector in tier:
            if selector in results:
                continue
            try:
                results[selector] = _summarize_dkim(ask(f"{selector}._domainkey.{domain}"))
            except DohError as exc:
                failed[selector] = exc
        if any(results.values()):
            break
        if failed:
            raise next(iter(failed.values()))
    summary = _summarize_dkim_collection(results)
    return {**summary, "selectors_unresolved": list(failed)} if failed else summary


# The record sections of a domain posture. Each finding rule ``dns_posture.<section>_...`` reads one of them.
DNS_RECORD_SECTIONS = ("spf", "dmarc", "dkim", "mta_sts", "tls_rpt", "bimi")


def unresolved_sections(record: Mapping[str, Any]) -> frozenset[str]:
    """The record sections of a domain posture, raw or normalised, that the resolver did not answer for.

    Every section, when a record with a ``resolver_error`` does not name them (a bundle from before each section was
    read on its own, or an unreadable record).
    """
    if not record.get("resolver_error"):
        return frozenset()
    named = record.get("unresolved_records")
    if isinstance(named, list) and named and all(name in DNS_RECORD_SECTIONS for name in named):
        return frozenset(named)
    return frozenset(DNS_RECORD_SECTIONS)


def spf_without_all(section: Any) -> bool | None:
    """``True`` when a published SPF section has neither an ``all`` term nor a ``redirect=``: RFC 7208 section 4.7 gives
    every other sender the neutral result, as ``?all`` does. ``None`` otherwise, or when its terms cannot be read."""
    if not isinstance(section, Mapping) or section.get("present") is not True or section.get("all_qualifier") is not None:
        return None
    terms = section.get("mechanisms")
    if not isinstance(terms, list) or any(not isinstance(term, str) for term in terms):
        return None
    lowered = [term.lower() for term in terms]
    return None if any(term.lstrip("+-~?") == "all" or term.startswith("redirect=") for term in lowered) else True


def dmarc_without_policy(section: Any) -> bool | None:
    """``True`` when a published DMARC section was read and has no ``p=`` value; ``None`` otherwise."""
    if not isinstance(section, Mapping) or section.get("present") is not True or "policy" not in section:
        return None
    return True if section["policy"] in (None, "") else None


_DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})


def dmarc_tag_duplicated(record: Mapping[str, Any], tag: str) -> bool:
    """Whether the DMARC record of a normalised DNS posture record gives ``tag`` more than once."""
    tags = record.get("dmarc_duplicate_tags")
    return isinstance(tags, list) and tag in tags


def dmarc_undecided_rules(section: Any) -> frozenset[str]:
    """What a raw DMARC section leaves open because it gives a tag more than once: ``policy`` (``p=``, or an inherited
    ``sp=``) and ``pct``. An open policy leaves both open, and a percentage matters only for a policy that enforces.
    A parent's section says nothing about a domain whose own record was passed over."""
    if isinstance(section, Mapping) and section.get("own_record_skipped") is True:
        return frozenset({"policy", "pct"})
    tags = section.get("duplicate_tags") if isinstance(section, Mapping) else None
    if not isinstance(tags, list):
        return frozenset()
    inherited = section.get("inherited") is True
    if "p" in tags or ("sp" in tags and inherited):
        return frozenset({"policy", "pct"})
    policy = section.get("subdomain_policy") if inherited and section.get("subdomain_policy") is not None else section.get("policy")
    enforces = str(policy or "").strip().lower() in {"quarantine", "reject"}
    return frozenset({"pct"}) if "pct" in tags and enforces else frozenset()


# The DKIM selectors that Auditex tries by itself.
DEFAULT_DKIM_SELECTORS = ("selector1", "selector2")
# Probed only when DEFAULT_DKIM_SELECTORS all miss. Covers common non-M365 origins
# (Google Workspace ``google``; SendGrid/Mailchimp/MailerLite ``s1``/``s2``;
# manual rotations ``k1``; legacy ``default``/``mail``).
FALLBACK_DKIM_SELECTORS = ("s1", "s2", "google", "default", "k1", "mail")

# CISA's DMARC aggregate report address (BOD 18-01; SCuBA MS.EXO.4.3v1 and GWS.GMAIL.4.3v1).
CISA_RUA = "reports@dmarc.cyber.dhs.gov"


def _report_mailboxes(uri: str) -> list[str]:
    """The addresses of a ``mailto:`` URI that have text on both sides of the ``@``: those before the ``?`` and those of
    its ``to`` header fields (RFC 6068 section 2). No other header field names a recipient."""
    scheme, _, rest = uri.strip().partition(":")
    if scheme.lower() != "mailto":
        return []
    to, _, header_fields = rest.split("!", 1)[0].partition("?")
    named = (field.partition("=") for field in header_fields.split("&"))
    recipients = [to, *(value for name, _, value in named if unquote(name).lower() == "to")]
    mailboxes = [mailbox.strip() for recipient in recipients for mailbox in unquote(recipient).split(",")]
    return [mailbox for mailbox in mailboxes if all(part.strip() for part in mailbox.rpartition("@")[::2])]


def own_report_addresses(addresses: Any) -> list[str] | None:
    """The entries of a DMARC address list at which the organisation itself can get reports, or ``None``.

    Receivers send reports to ``mailto:`` addresses only (RFC 7489 section 6.2), and CISA's address is not a contact of
    the organisation. A ``!`` and a size may follow an address.
    """
    if not isinstance(addresses, list):
        return None
    return [entry for entry in addresses
            if isinstance(entry, str) and any(mailbox.lower() != CISA_RUA for mailbox in _report_mailboxes(entry))]


def dmarc_policy_valid(record: Mapping[str, Any]) -> bool | None:
    """Whether the ``p=`` of a normalised DNS posture record is a DMARC policy; ``None`` when it cannot be read, or when
    the record gives more than one."""
    if dmarc_tag_duplicated(record, "p"):
        return None
    policy = record.get("dmarc_policy")
    if isinstance(policy, str):
        return policy.strip().lower() in _DMARC_POLICIES
    return False if record.get("dmarc_policy_absent") is True else None


def applied_dmarc_policy(record: Mapping[str, Any]) -> str | None:
    """The policy receivers apply to the domain of a normalised DNS posture record, or ``None`` without a valid ``p=``.

    A record inherited from a parent applies its ``sp=``, else its ``p=``. An ``sp=`` that is not a policy acts as
    ``none`` (RFC 7489 sections 6.3 and 6.6.3), as the value rules read it.
    """
    if not dmarc_policy_valid(record):
        return None
    policy = record["dmarc_policy"]
    if record.get("dmarc_inherited") is True and dmarc_tag_duplicated(record, "sp"):
        return None
    if record.get("dmarc_inherited") is True and record.get("dmarc_subdomain_policy") is not None:
        policy = str(record["dmarc_subdomain_policy"])
        if policy.strip().lower() not in _DMARC_POLICIES:
            return "none"
    return policy.strip().lower()


def sends_no_mail(record: Mapping[str, Any]) -> bool | None:
    """Whether a normalised DNS posture record is that of a domain that says it sends no mail: ``v=spf1 -all``, which
    approves no sender, is its whole SPF record, and none of the DKIM selectors that were tried holds a key.

    A domain that signs its mail under another selector is not seen, so this is the domain's own word, not a proof.
    ``None`` when an answer that decides it was not read and nothing that was read rules it out.
    """
    unread = unresolved_sections(record)
    if record.get("dkim_selectors_present"):
        return False
    if "spf" not in unread:
        terms = record.get("spf_mechanisms")
        if record.get("spf_present") is not True or record.get("spf_multiple_records") or not isinstance(terms, list):
            return False
        if [str(term).lower() for term in terms] != ["-all"]:
            return False
    return None if {"spf", "dkim"} & unread or record.get("dkim_selectors_unresolved") else True


def unknown_posture(probed_selectors: Iterable[str]) -> dict[str, Any]:
    """The record sections before the resolver answered for them: ``present`` is ``None``, never ``False``.

    A resolver failure says nothing about what the domain publishes, so no record is called absent.
    The selectors are listed as probed, not as missing.
    """
    return {
        "spf": {"present": None, "kind": "spf"},
        "dmarc": {"present": None, "kind": "dmarc"},
        "dkim": {"selectors_present": [], "selectors_missing": [], "selectors_unresolved": list(probed_selectors)},
        "mta_sts": {"dns_present": None},
        "tls_rpt": {"present": None, "kind": "tls_rpt"},
        "bimi": {"present": None, "kind": "bimi"},
    }


def _summarize_spf(records: list[str]) -> dict[str, Any]:
    parsed_records = [parsed for rec in records if (parsed := parse_spf(rec)) is not None]
    if not parsed_records:
        return _absent("spf")
    parsed = parsed_records[0]
    return {
        "present": True,
        "all_qualifier": parsed.get("all_qualifier"),
        "mechanisms": parsed.get("mechanisms"),
        "raw": parsed.get("raw"),
        # RFC 7208 §4.5: multiple v=spf1 records yield PermError on the receiver side,
        # which makes both records ineffective. Surface the violation so findings can fire.
        "multiple_records": len(parsed_records) > 1,
    }


# A record begins with the version, whose value must match precisely, else receivers ignore the whole record (RFC 7489
# sections 6.3 and 6.6.3); only the name of the tag is case-insensitive.
_DMARC_RECORD_START = re.compile(r"[vV]\s*=\s*DMARC1\s*(?:;|$)")
_DMARC_RECORD_ALIKE = re.compile(r"\s*v\s*=\s*DMARC1\s*(?:;|$)", re.IGNORECASE)
# Also a version that runs on: "v=DMARC1 p=reject" without the semicolon is a common slip.
_DMARC_RECORD_MEANT = re.compile(r"\s*v\s*=\s*DMARC1", re.IGNORECASE)


def _summarize_dmarc(records: list[str]) -> dict[str, Any]:
    # RFC 7489 section 6.6.3: only strings that begin with v=DMARC1 are records; with more than one a receiver applies
    # no DMARC policy at all, so the domain has no effective record (dmarc_missing fires) (review R109). A string that
    # only looks like a record (v=dmarc1, a space in front) counts here too: receivers ignore it, but somebody meant to
    # publish something else than what applies, so it never helps a control to pass. One whose version runs on
    # (v=DMARC1 p=none) counts only when no record stands beside it.
    alike = [rec for rec in records if _DMARC_RECORD_ALIKE.match(rec)]
    if len(alike) > 1:
        return {**_absent("dmarc"), "multiple_records": True, "record_count": len(alike)}
    parsed = parse_dmarc(alike[0]) if alike else None
    if parsed is None:
        meant = any(_DMARC_RECORD_MEANT.match(rec) for rec in records)
        return {**_absent("dmarc"), **({"record_invalid": True} if meant else {})}
    pct = parsed.get("pct")
    pct_partial = isinstance(pct, int) and 0 <= pct < 100
    return {
        "present": True,
        "policy": parsed.get("policy"),
        "subdomain_policy": parsed.get("subdomain_policy"),
        "pct": pct,
        "pct_partial": pct_partial,
        "aggregate_addresses": parsed.get("aggregate_addresses"),
        "aggregate_addresses_invalid": parsed.get("aggregate_addresses_invalid"),
        "forensic_addresses": parsed.get("forensic_addresses"),
        "forensic_addresses_invalid": parsed.get("forensic_addresses_invalid"),
        "raw": parsed.get("raw"),
        "multiple_records": False,
        **({"duplicate_tags": parsed["duplicate_tags"]} if parsed["duplicate_tags"] else {}),
    }


# Both version tags are case-sensitive and come first (RFC 8461 section 3.1, RFC 8460 section 3).
_MTA_STS_RECORD_START = re.compile(r"v=STSv1\s*(?:;|$)")
_TLS_RPT_RECORD_START = re.compile(r"v=TLSRPTv1\s*(?:;|$)")
_MTA_STS_ID = re.compile(r"[A-Za-z0-9]{1,32}")


def _summarize_mta_sts(records: list[str]) -> dict[str, Any]:
    """A sender ignores a record without a valid ``id``, and every record when there are several (RFC 8461 section 3.1).
    Such a domain has no MTA-STS in effect: ``dns_present`` is false and ``record_invalid`` says why."""
    parsed_records = [parsed for rec in records if (parsed := parse_mta_sts(rec)) is not None]
    if len(parsed_records) == 1 and _MTA_STS_ID.fullmatch(parsed_records[0]["id"] or ""):
        return {"dns_present": True, "id": parsed_records[0]["id"], "raw": parsed_records[0]["raw"]}
    attempt = next((rec for rec in records if "v=stsv1" in rec.lower()), None)
    absent = {"dns_present": False, "id": None, "raw": attempt}
    return absent if attempt is None else {**absent, "record_invalid": True}


def _summarize_tls_rpt(records: list[str]) -> dict[str, Any]:
    """No report is sent for a record without a usable ``rua``, or when there are several records (RFC 8460 section 3)."""
    parsed_records = [parsed for rec in records if (parsed := parse_tls_rpt(rec)) is not None]
    if len(parsed_records) == 1 and any(_is_valid_dmarc_uri(uri) for uri in parsed_records[0]["rua"]):
        return {"present": True, "rua": parsed_records[0]["rua"], "raw": parsed_records[0]["raw"]}
    attempt = next((rec for rec in records if "v=tlsrptv1" in rec.lower()), None)
    return _absent("tls_rpt") if attempt is None else {**_absent("tls_rpt"), "record_invalid": True, "raw": attempt}


def _summarize_bimi(records: list[str]) -> dict[str, Any]:
    parsed = next((parsed for rec in records if (parsed := parse_bimi(rec)) is not None), None)
    if parsed is None:
        return _absent("bimi")
    return {
        "present": True,
        "logo_url": parsed.get("logo_url"),
        "logo_url_is_https": parsed.get("logo_url_is_https"),
        "authority_url": parsed.get("authority_url"),
        "authority_url_is_https": parsed.get("authority_url_is_https"),
        "raw": parsed.get("raw"),
    }


def _summarize_dkim(records: list[str]) -> dict[str, Any] | None:
    for record in records:
        text = record.strip()
        if "v=dkim1" in text.lower() or "k=" in text.lower():
            tags = _split_semicolon_tags(text)
            if "p" in tags and not tags["p"].strip():
                # RFC 6376 section 3.6.1: an empty ``p=`` revokes the key. The selector no longer signs anything.
                continue
            return {
                "present": True,
                "key_type": tags.get("k"),
                "raw": record,
            }
    return None


def _summarize_dkim_collection(results: dict[str, dict[str, Any] | None]) -> dict[str, Any]:
    selectors_present = [name for name, value in results.items() if value]
    selectors_missing = [name for name, value in results.items() if not value]
    return {
        "selectors_present": selectors_present,
        "selectors_missing": selectors_missing,
        "selector_details": {name: value for name, value in results.items() if value},
    }


def _absent(kind: str) -> dict[str, Any]:
    return {"present": False, "kind": kind}
