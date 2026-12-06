"""Google Workspace fixture operators and raw-evidence predicates for the planted signals."""
from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterator
from copy import deepcopy
from datetime import datetime, timedelta

from .mutate import (
    WINDOW,
    Hit,
    Mutation,
    Row,
    address_key,
    apply_data,
    at,
    data_mutation,
    domain_key,
    fixture_now,
    instant,
    paired,
    recent,
    records,
    rows,
)
from .traps_gws import GOOGLE_OWNED_CLIENT_ID

REPORTS = "https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities"
PAGING = REPORTS + "/list"
TOKENS = "https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens"
TOKEN_EVENTS = "https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token"
USERS = "https://developers.google.com/workspace/admin/directory/reference/rest/v1/users"
FILTERS = "https://developers.google.com/workspace/gmail/api/guides/filter_settings"
ACTIVITY_TIMES = "https://developers.google.com/workspace/admin/reports/v1/guides/push"
DWD_SCOPES = "https://developers.google.com/workspace/guides/create-credentials"
DWD = "gws.dwd_client"
OAUTH = "gws.oauth_scope"
GMAIL = "gws.gmail_forwarding_filter"
ADMIN = "gws.super_admin"
SPREAD = "gws.token_authorize_spread"
TRASH = "gws.filter_trashes_security_sender"
AUTH = "AUTHORIZE_API_CLIENT_ACCESS"
REMOVE = "REMOVE_API_CLIENT_ACCESS"
VENDOR = "no-reply@accounts.google.com"

# The fixture operators start with a single sender. The oracle also reads
# alternate sender expressions and negative sender constraints.
FROM_TERM = re.compile(r'\s*from:(?:"([^"\s]+)"|([^"\s]+))\s*', re.IGNORECASE)
SINGLE_SENDER = re.compile(r"[\w.+%'-]+@[\w.-]+")
QUERY_CLAUSE = re.compile(
    r'"[^"]*"|(?<![\w:"-])(?P<negative>-?)from:(?P<sender>\([^()]*\)|\{[^{}]*\}|"[^"]*"|[^\s{}()|]+)',
    re.IGNORECASE,
)
ALTERNATIVE = re.compile(r'\s*\|\s*|\s+OR\s+', re.IGNORECASE)
SENDER_TEXT = re.compile(r"[\w.+%@'-]+(?: [\w.+%@'-]+)*")


def _parameters(event: Row) -> dict[str, Row]:
    return {parameter["name"]: parameter for parameter in records(event.get("parameters")) if isinstance(parameter.get("name"), str)}


def _events(sample: Row, *, token: bool = False) -> Iterator[tuple[Row, Row, dict[str, Row]]]:
    collector, section = (
        ("google_token_authorize_events", "tokenAuthorizeEvents") if token else ("google_breach_events", "breachEvents")
    )
    for row in rows(sample, collector, section):
        yield from ((row, event, _parameters(event)) for event in records(row.get("events")))


def _scopes(value) -> set[str]:
    if isinstance(value, str):
        return set(re.split(r"[\s,]+", value.strip())) - {""}
    return {scope for scope in value if isinstance(scope, str) and scope} if isinstance(value, list) else set()


def _scope_category(scope: str) -> str:
    if scope == "https://mail.google.com/":
        return "gmail"
    name = scope.removeprefix("https://www.googleapis.com/auth/") if scope.startswith("https://www.googleapis.com/auth/") else ""
    if name.startswith("gmail."):
        return "gmail"
    if name in ("drive", "drive.readonly", "cloud-platform"):
        return name
    if name.startswith("admin.directory.") and not name.endswith(".readonly"):
        return "directory-write"
    if name.startswith("admin.") or name.startswith("script."):
        return "other-broad"
    return ""


def _delegations(sample: Row, now: datetime) -> Iterator[Hit]:
    """The latest event for a client through as-of authorises it within the window."""
    history: dict[str, list[tuple[datetime, str, str, set[str]]]] = defaultdict(list)
    for row, event, params in _events(sample):
        when = instant(at(row, "id", "time"))
        ident, client, name = at(row, "id", "uniqueQualifier"), at(params, "API_CLIENT_NAME", "value"), event.get("name")
        if isinstance(client, str) and client and ident and name in (AUTH, REMOVE) and when and when <= now:
            scopes = _scopes(at(params, "API_SCOPES", "multiValue") or at(params, "API_SCOPES", "value"))
            history[client].append((when, ident, name, scopes))
    for client, entries in history.items():
        when, ident, name, scopes = max(entries, key=lambda item: (item[0], item[2] == REMOVE, item[1]))
        if name == AUTH and when >= now - WINDOW and scopes:
            broad = any(_scope_category(scope) in {"gmail", "drive", "directory-write", "cloud-platform"} for scope in scopes)
            severity = "high" if broad else "medium"
            yield Hit(DWD, "broad_scopes" if broad else "narrow_scopes", (client, ident), severity)


def _anonymous_tokens(sample: Row) -> Iterator[Hit]:
    """A broad grant is held by a non-Google anonymous OAuth client."""
    for row in rows(sample, "google_directory", "oauthGrants"):
        client, user = row.get("clientId"), row.get("userKey")
        scopes = _scopes(row["scopes"]) if isinstance(row.get("scopes"), list) else set()
        if (client and address_key(user) and client != GOOGLE_OWNED_CLIENT_ID and row.get("anonymous") is True
                and any(_scope_category(scope) for scope in scopes)):
            kind = "anonymous_script_scopes" if any(scope.startswith("https://www.googleapis.com/auth/script.") for scope in scopes) else "anonymous"
            yield Hit(OAUTH, kind, (client, user))


def _admins(sample: Row, now: datetime) -> Iterator[Hit]:
    """A current super admin has a recent creation date or a recent grant naming that same user."""
    grants = defaultdict(list)
    for row, event, params in _events(sample):
        role = at(params, "ROLE_NAME", "value")
        if (event.get("name") == "GRANT_ADMIN_PRIVILEGE"
                or (event.get("name") == "ASSIGN_ROLE" and role in {"_SEED_ADMIN_ROLE", "Super Admin", "SUPER_ADMIN"})):
            if (ident := at(row, "id", "uniqueQualifier")) and recent(at(row, "id", "time"), now):
                grants[address_key(at(params, "USER_EMAIL", "value"))].append(ident)
    for user in rows(sample, "google_directory", "users"):
        if user.get("isAdmin") is True and user.get("id") and (email := address_key(user.get("primaryEmail"))):
            if recent(user.get("creationTime"), now):
                yield Hit(ADMIN, "new_account", (user["id"],))
            for ident in grants[email]:
                yield Hit(ADMIN, "grant_event", (user["id"], ident))


def _spread(sample: Row, now: datetime) -> Iterator[Hit]:
    """Five distinct actors authorised the same non-allow-listed client within the window."""
    actors = defaultdict(set)
    for row, event, params in _events(sample, token=True):
        profile = at(row, "actor", "profileId")
        actor = profile if isinstance(profile, str) and profile else address_key(at(row, "actor", "email"))
        client = at(params, "client_id", "value")
        if (event.get("name") == "authorize" and isinstance(client, str) and client and client != GOOGLE_OWNED_CLIENT_ID
                and actor and recent(at(row, "id", "time"), now)):
            actors[client].add(actor)
    for client, users in actors.items():
        if len(users) >= 5:
            yield Hit(SPREAD, "five_distinct_users", (client,))


def _sender_options(expression: str) -> set[str]:
    text = expression.strip()
    braces = text.startswith("{") and text.endswith("}")
    if braces or (text.startswith("(") and text.endswith(")")):
        text = text[1:-1].strip()
    alternatives = ALTERNATIVE.split(text)
    if braces and len(alternatives) == 1:
        alternatives = text.split()
    senders = set()
    for part in alternatives:
        term = part.strip().strip('"').casefold()
        if display := re.fullmatch(r'[^<>]*<([^<>]+)>', term):
            term = display[1].strip()
        if not SENDER_TEXT.fullmatch(term) or term.count("@") > 1:
            return set()
        senders.add(address_key(term) or term)
    return senders


def _matches_sender(candidate: str, terms: set[str]) -> bool:
    return any(candidate == term if "@" in term else term != "me" and term in candidate for term in terms)


def _matches_security_sender(criteria, candidates: set[str]) -> bool | None:
    if not isinstance(criteria, dict):
        return None
    required: list[set[str]] = []
    excluded: set[str] = set()
    if "from" in criteria:
        if not isinstance(criteria["from"], str) or not (terms := _sender_options(criteria["from"])):
            return None
        required.append(terms)
    for field in ("query", "negatedQuery"):
        if field not in criteria:
            continue
        query = criteria[field]
        if not isinstance(query, str) or not query.strip() or query.count('"') % 2:
            return None
        clauses = [match for match in QUERY_CLAUSE.finditer(query) if match["sender"] is not None]
        if re.search(r'\bfrom:', QUERY_CLAUSE.sub("", query), re.IGNORECASE):
            return None
        positive: list[set[str]] = []
        previous = None
        braces = query.strip().startswith("{") and query.strip().endswith("}")
        for clause in clauses:
            terms = _sender_options(clause["sender"])
            if not terms:
                return None
            if clause["negative"] or field == "negatedQuery":
                excluded.update(terms)
                previous = None
            else:
                between = query[previous.end():clause.start()].strip() if previous else ""
                if previous and (between.upper() in {"OR", "|"} or (braces and not between)):
                    positive[-1].update(terms)
                else:
                    positive.append(terms)
                previous = clause
        if len(clauses) == 1 and positive:
            tail = query[clauses[0].end():]
            if separator := ALTERNATIVE.match(tail):
                positive[0].update(_sender_options(tail[separator.end():]))
        required.extend(positive)
    if not required:
        return False
    return any(all(_matches_sender(candidate, terms) for terms in required)
               and not _matches_sender(candidate, excluded) for candidate in candidates)


def _filters(sample: Row) -> Iterator[Hit]:
    """Gmail forwards beyond the accepted domains or suppresses a configured security sender."""
    domains = {domain_key(row.get("domainName")) for row in rows(sample, "google_directory", "domains") if row.get("verified") is True}
    candidates = {VENDOR} | {f"{local}@{domain}" for local in ("security", "it", "helpdesk") for domain in domains if domain}
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        user = box.get("userEmail")
        if not address_key(user):
            continue
        auto_target = at(box, "autoForwarding", "emailAddress")
        if (at(box, "autoForwarding", "enabled") is True and address_key(auto_target)
                and address_key(auto_target).rpartition("@")[2] not in domains):
            yield Hit(GMAIL, "auto_forward", (user, auto_target))
        for entry in records(box.get("filters")):
            ident, action = entry.get("id"), entry.get("action")
            if not ident or not isinstance(action, dict):
                continue
            target = action.get("forward")
            if address_key(target) and address_key(target).rpartition("@")[2] not in domains:
                remove = action.get("removeLabelIds")
                kind = "hidden_filter" if isinstance(remove, list) and "INBOX" in remove else "forward_filter"
                yield Hit(GMAIL, kind, (ident, user, target))
            add, remove = action.get("addLabelIds", []), action.get("removeLabelIds", [])
            if not all(isinstance(labels, list) and all(isinstance(label, str) and label for label in labels)
                       for labels in (add, remove)):
                yield Hit(TRASH, "sender_unreadable", (ident,))
                continue
            if "TRASH" not in add and "INBOX" not in remove:
                continue
            matches = _matches_security_sender(entry.get("criteria"), candidates)
            if matches is None or set(add) & set(remove):
                # Refuse to certify a new destructive filter whose predicate the fixture oracle cannot interpret.
                yield Hit(TRASH, "sender_unreadable", (ident,))
            elif matches:
                yield Hit(TRASH, "trashes_security_mail", (ident,))


def indicators(sample: Row, now: datetime) -> Iterator[Hit]:
    yield from _delegations(sample, now)
    yield from _anonymous_tokens(sample)
    yield from _admins(sample, now)
    yield from _spread(sample, now)
    yield from _filters(sample)


def _ids(targets: tuple[Row, ...]) -> set[str]:
    return {ident for label in targets for ident in label["object_ids"]}


def _relevant(row: Row, params: dict[str, Row], ids: set[str]) -> bool:
    return at(row, "id", "uniqueQualifier") in ids or any(at(params, key, "value") in ids for key in ("API_CLIENT_NAME", "USER_EMAIL", "client_id"))


def _activity_times(names: set[str], form: str, *, token: bool = False):
    def edit(sample, targets, rng):
        ids = _ids(targets)
        selected = {id(row): row for row, event, params in _events(sample, token=token)
                    if event.get("name") in names and _relevant(row, params, ids)}
        if form in ("boundary", "inside"):
            clock = fixture_now(sample)
            selected = {key: row for key, row in selected.items() if recent(row["id"].get("time"), clock)}
            if selected:
                first = min(instant(row["id"]["time"]) for row in selected.values())
                shift = clock - WINDOW + timedelta(seconds=form == "inside") - first
                for row in selected.values():
                    row["id"]["time"] = (instant(row["id"]["time"]) + shift).isoformat().replace("+00:00", "Z")
        else:
            for row in selected.values():
                apply_data(row, {"op": "time", "path": "/id/time", "value": form}, rng)

    return edit


def _dwd_order(sample, targets, rng):
    ids = _ids(targets)
    for row, event, params in _events(sample):
        if event.get("name") == AUTH and _relevant(row, params, ids):
            if isinstance(scopes := at(params, "API_SCOPES", "multiValue"), list):
                scopes.reverse()
            event["parameters"].reverse()
    # Audit history is grouped by client and event time, independent of arrival order from the streams.
    sample["google_breach_events"]["breachEvents"]["value"].reverse()


def _dwd_scope_text(sample, targets, rng):
    ids = _ids(targets)
    for row, event, params in _events(sample):
        if event.get("name") == AUTH and _relevant(row, params, ids):
            scope = params["API_SCOPES"]
            scope["value"] = ",  ".join(reversed(scope.pop("multiValue")))


def _oauth_array(sample, targets, rng):
    ids = _ids(targets)
    for row in rows(sample, "google_directory", "oauthGrants"):
        if row.get("clientId") in ids:
            row["scopes"].reverse()


def _gmail_conditions(sample, targets, rng):
    ids = _ids(targets)
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        if at(box, "autoForwarding", "emailAddress") in ids:
            box["autoForwarding"]["disposition"] = "leaveInInbox"
        for entry in records(box.get("filters")):
            if entry.get("id") in ids and (sender := at(entry, "criteria", "from")):
                del entry["criteria"]["from"]
                entry["criteria"]["query"] = f"from:{sender.upper()}"


def _label_shape(sample, targets, rng):
    ids = _ids(targets)
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        for entry in records(box.get("filters")):
            if entry.get("id") not in ids:
                continue
            action = entry["action"]
            # STARRED does not alter whether the rule trashes or forwards the message.
            action["addLabelIds"] = ["STARRED", *(label for label in action.get("addLabelIds", []) if label != "STARRED")]


def _archive_read(sample, targets, rng):
    ids = _ids(targets)
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        for entry in records(box.get("filters")):
            removed = at(entry, "action", "removeLabelIds")
            if entry.get("id") in ids and isinstance(removed, list) and "INBOX" in removed and "UNREAD" not in removed:
                removed.insert(0, "UNREAD")


def _trash_sender(sample, targets, rng):
    ids = _ids(targets)
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        for entry in records(box.get("filters")):
            if entry.get("id") in ids and (query := at(entry, "criteria", "query")):
                if match := FROM_TERM.fullmatch(query):
                    entry["criteria"] = {"from": match[1] or match[2]}


def _sender_form(field, template):
    def edit(sample, targets, rng):
        ids = _ids(targets)
        for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
            for entry in records(box.get("filters")):
                if entry.get("id") not in ids:
                    continue
                criteria = entry["criteria"]
                if "from" in criteria and "query" in criteria:
                    continue
                sender = criteria.get("from", "")
                query = criteria.get("query", "")
                if not sender and isinstance(query, str) and (match := FROM_TERM.fullmatch(query)):
                    sender = match[1] or match[2]
                if isinstance(sender, str) and SINGLE_SENDER.fullmatch(sender):
                    criteria.pop("from", None)
                    criteria.pop("query", None)
                    criteria[field] = template.format(sender=sender)

    return edit


def _trash_to_archive(sample, targets, rng):
    ids = _ids(targets)
    for box in rows(sample, "google_gmail_settings", "mailboxSettings"):
        for entry in records(box.get("filters")):
            if entry.get("id") not in ids:
                continue
            action = entry["action"]
            labels = action.get("addLabelIds", [])
            if "TRASH" in labels:
                action["addLabelIds"] = [label for label in labels if label != "TRASH"]
                action["removeLabelIds"] = list(dict.fromkeys([*action.get("removeLabelIds", []), "INBOX", "UNREAD"]))


def _admin_shape(sample, targets, rng):
    ids = _ids(targets)
    for user in rows(sample, "google_directory", "users"):
        if user.get("id") in ids:
            user["name"]["fullName"] = unicodedata.normalize(rng.choice(("NFC", "NFD")), " Élodie Ｌaurent ")
            user["kind"] = "admin#directory#user"
    for row, event, params in _events(sample):
        if _relevant(row, params, ids) and (email := at(params, "USER_EMAIL", "value")):
            local, sep, domain = email.rpartition("@")
            params["USER_EMAIL"]["value"] = local + sep + domain.upper()
            event["parameters"].reverse()


def _admin_time(sample, targets, rng):
    _activity_times({"GRANT_ADMIN_PRIVILEGE", "ASSIGN_ROLE"}, "fractional")(sample, targets, rng)
    for user in rows(sample, "google_directory", "users"):
        if user.get("id") in _ids(targets):
            # Directory time uses ISO 8601. Keep the same instant and millisecond precision.
            apply_data(user, {"op": "time", "path": "/creationTime", "value": "offset-zero"}, rng)


def _repeat_actor(sample, targets, rng):
    ids = _ids(targets)
    stream = sample["google_token_authorize_events"]["tokenAuthorizeEvents"]["value"]
    for row, event, params in _events(sample, token=True):
        if event.get("name") == "authorize" and _relevant(row, params, ids):
            clone = deepcopy(row)
            # A second authorisation by the same user is an independent activity, not a fifth user.
            clone["id"]["time"] = (instant(row["id"]["time"]) + timedelta(microseconds=1)).isoformat().replace("+00:00", "Z")
            # Exercise the flattened list with a repeat adjacent to the next group's activities.
            stream.insert(min(2, len(stream)), clone)
            return


def _token_scopes(sample, targets, rng):
    ids = _ids(targets)
    for i, (row, event, params) in enumerate(_events(sample, token=True)):
        if event.get("name") == "authorize" and _relevant(row, params, ids):
            # The spread signal depends on actor and client, so vary the order of a legitimate multi-scope consent.
            scopes = [params["scope"]["value"], "https://www.googleapis.com/auth/userinfo.email"]
            if i % 2:
                scopes.reverse()
            params["scope"]["value"] = " ".join(scopes)


def _benign_twins(sample, targets, rng):
    sample["google_directory"]["users"]["value"].reverse()
    sample["google_gmail_settings"]["mailboxSettings"]["value"].reverse()
    for grant in rows(sample, "google_directory", "oauthGrants"):
        if "displayText" in grant:
            grant["displayText"] = unicodedata.normalize(rng.choice(("NFC", "NFD")), f" {grant['displayText']} Café ")
    _oauth_array(sample, targets, rng)
    _dwd_order(sample, targets, rng)
    _activity_times({AUTH, REMOVE}, "fractional")(sample, targets, rng)
    _gmail_conditions(sample, targets, rng)
    _admin_shape(sample, targets, rng)
    _admin_time(sample, targets, rng)


OPERATORS = (
    *paired(DWD, "activity-scope-order", f"Reports Activity carries a parameter collection and multi-valued parameter arrays. {REPORTS}", _dwd_order),
    *paired(DWD, "scope-text", f"Activity parameters support string values and Google Admin records a comma-delimited DWD scope selection. {DWD_SCOPES}",
            _dwd_scope_text),
    *paired(DWD, "fractional-time", f"Reports activity time can contain milliseconds, as in the Reports API time format. {PAGING}",
            _activity_times({AUTH, REMOVE}, "fractional")),
    *paired(DWD, "window-start", f"The Reports API returns activities from startTime until endTime. {PAGING}",
            _activity_times({AUTH}, "boundary"), benign=False),
    *paired(DWD, "timezone-offset", f"The Reports Activity time example uses an ISO 8601 non-UTC offset. {ACTIVITY_TIMES}",
            _activity_times({AUTH, REMOVE}, "offset-east")),
    *paired(OAUTH, "scope-array-order", f"Directory Token lists scope strings in an array. {TOKENS}", _oauth_array, benign=False),
    *paired(GMAIL, "forward-condition-form", f"Gmail criteria support From or an advanced query, and auto-forwarding can leave mail in Inbox. {FILTERS}",
            _gmail_conditions),
    *paired(GMAIL, "extra-system-label", f"Gmail settings filters can add the STARRED system label alongside their original action. {FILTERS}",
            _label_shape),
    *paired(GMAIL, "archive-and-read", f"Gmail can mark a forwarded message as read in addition to archiving it. {FILTERS}",
            _archive_read, benign=False),
    *paired(ADMIN, "user-and-event-shape", f"Directory User has kind and name fields and Reports carries USER_EMAIL as a string. {USERS}",
            _admin_shape, benign=False),
    *paired(ADMIN, "timestamp-form", f"Directory creationTime is ISO 8601, and a Reports audit time can carry a fractional second. {USERS}",
            _admin_time, benign=False),
    *paired(SPREAD, "repeat-actor", f"Reports logs user token authorisations as individual activities, including repeats. {TOKEN_EVENTS}", _repeat_actor),
    *paired(SPREAD, "scope-string-order", f"Reports token authorise records scopes as a string. {TOKEN_EVENTS}", _token_scopes),
    *paired(SPREAD, "window-inside", f"Reports activity can occur one second inside the observation window. {PAGING}",
            _activity_times({"authorize"}, "inside", token=True), benign=False),
    *paired(TRASH, "from-field", f"Gmail accepts a From filter criterion for an equivalent from: query. {FILTERS}", _trash_sender),
    *paired(TRASH, "extra-system-label", f"Gmail can add STARRED and TRASH to the same incoming message. {FILTERS}", _label_shape),
    *paired(TRASH, "archive-security-mail", f"Gmail removes INBOX and UNREAD to archive and mark mail as read. {FILTERS}",
            _trash_to_archive, benign=False),
    *(op for signal in (TRASH, GMAIL)
      for name, field, template in (
          ("from-or", "from", "{sender} OR alerts"),
          ("from-pipe", "from", "{sender} | alerts"),
          ("from-braces", "from", "{{alerts {sender}}}"),
          ("query-from-group", "query", "from:({sender})"),
          ("query-from-or", "query", "from:{sender} OR alerts"),
          ("from-display-name", "from", "Security Team <{sender}>"),
      )
      for op in paired(signal, name, f"Gmail accepts From and advanced query criteria. {FILTERS} "
                       "https://support.google.com/mail/answer/7190", _sender_form(field, template), benign=False)),
    data_mutation("gws.token_authorize_spread/page-order", "gws", "evasion", SPREAD,
                  f"The same token activities can be returned in batches, then replayed as a flat list. {PAGING}",
                  [{"op": "shuffle", "path": "/google_token_authorize_events/tokenAuthorizeEvents/value"}]),
    Mutation("gws.any/benign-twins", "gws", "benign", None, f"Directory users and event lists may span pages and user names are strings. {USERS}",
             _benign_twins),
)
