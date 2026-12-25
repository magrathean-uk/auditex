"""Collector for mailbox forwarding settings and inbox rules.

Targets the #1 BEC indicator: rules that forward to external recipients or
hide messages from the user (delete them, or move them to RSS Feeds, Junk,
Deleted Items, Archive or Conversation History). A rule limited to named senders
is marked, because the finding grades it lower. Reads via Microsoft Graph so a Global Reader / Global
Admin with `MailboxSettings.Read` can audit a tenant without Exchange Online
PowerShell. Message content is never read, so `Mail.Read` is not requested. Rule move targets are folder IDs,
resolved from folder metadata (mailFolders routes only) with the optional `Mail.ReadBasic.All`, the grant Microsoft
documents for those routes. Auto-reply message
bodies come back with mailboxSettings and are dropped before they reach raw or normalized output.
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable, Iterator
from typing import Any
from urllib.parse import urlsplit

from ..collection_gaps import sampling
from ..data_minimisation import (
    SECURITY_SENDER_SUPPRESSED,
    graph_security_sender_suppressed,
    minimise_graph_inbox_rule,
    minimise_mailbox_settings,
    rule_sender_address,
)
from ..graph import (
    GRAPH_BATCH_CHUNK_SIZE,
    GRAPH_ROOT,
    GraphClient,
    GraphError,
    graph_host_url,
)
from ._endpoint_reads import STATUS_NOT_FOUND, STATUS_OK, ObjectRead, read_endpoints
from .base import (
    USER_PAGE_SIZE,
    Collector,
    CollectorResult,
    _classify_graph_error,
    context_limit,
    record_truncation,
)

_USER_SELECT = "id,userPrincipalName,mail,accountEnabled,userType"
_HIDE_FROM_USER_FOLDERS = {
    "rss feeds",
    "rss subscriptions",
    "junk email",
    "junk e-mail",
    "deleted items",
    "deleteditems",
    "archive",
    "conversation history",
}
# Well-known folder names Graph resolves in any mailbox language (R006). RSS Feeds has none, so it is matched by its
# display name in the top-level folder list.
_HIDE_FROM_USER_WELL_KNOWN = ("junkemail", "deleteditems", "archive", "conversationhistory")
# A sender word that names a domain or an address; a shorter word ("a", "@", "com") can match any sender.
_SENDER_DOMAIN = re.compile(r"[a-z0-9-]+\.[a-z]{2,}", re.IGNORECASE)


class MailboxForwardingCollector(Collector):
    name = "mailbox_forwarding"
    description = "Mailbox forwarding settings and inbox rules per licensed user."
    required_permissions = [
        "User.Read.All",
        "MailboxSettings.Read",
        "Directory.Read.All",
    ]
    # Folder metadata for inbox-rule move targets (R006); without it those rules read unknown, never clean.
    optional_permissions = ["Mail.ReadBasic.All"]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient | None = context.get("client")
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        payload: dict[str, Any] = {
            "messageRules": {"value": []},
            "mailboxSettings": {"value": []},
        }

        users = self._fetch_users(
            client, coverage, log_event, limit=context_limit(context), page_size=context.get("page_size")
        )
        users_cut = coverage[-1].get("collection_truncated") is True
        accepted_domains = self._fetch_accepted_domains(client, coverage, log_event)
        domains_complete = coverage[-1]["status"] == "ok"

        all_rules: list[dict[str, Any]] = []
        all_settings: list[dict[str, Any]] = []
        folder_refusal: dict[str, Any] | None = None
        recipients_unknown = False
        # A mailbox read in full is stored at once, so an interrupted sweep is continued after it (CollectorProgress).
        progress = context.get("progress") if domains_complete else None
        domains = sorted(accepted_domains)
        mailboxes = [user for user in users if _can_have_mailbox(user)]
        kept = {
            user["id"]: stored for user in mailboxes
            if progress is not None and (stored := progress.get(user["id"], [domains, user])) is not None
        }
        reads = self._read_mailboxes(client, [user for user in mailboxes if user["id"] not in kept], log_event)
        for user in mailboxes:
            user_id = user["id"]
            if (stored := kept.get(user_id)) is not None:
                all_rules.extend(stored["rules"])
                all_settings.extend(stored["settings"])
                coverage.extend(stored["coverage"])
                continue
            (user_rules, rules_status), settings_read = next(reads)
            first_rule, first_setting, first_row = len(all_rules), len(all_settings), len(coverage)
            coverage.append(rules_status)
            # Graph returns moveToFolder as a folder ID, so the user's hide-from-user folders are resolved to IDs,
            # but only when a rule moves mail somewhere a display name does not already settle.
            hide_folder_ids: set[str] | None = set()
            deleted_folder_ids: set[str] | None = set()
            if any(_needs_folder_resolution(rule) for rule in user_rules):
                if folder_refusal is not None:
                    # The folder read was already refused for the run's credential: later users' move rules stay
                    # unknown on that one gap row instead of sending the same refused read per user.
                    hide_folder_ids = deleted_folder_ids = None
                    folder_refusal["unresolved_user_count"] += 1
                else:
                    hide_folder_ids, deleted_folder_ids, folders_status = self._resolve_hide_folders(client, user_id)
                    coverage.append(folders_status)
                    if folders_status.get("error_class") in _REFUSAL_CLASSES:
                        folder_refusal = folders_status
            for rule in user_rules:
                classified = _classify_message_rule(
                    rule, user, accepted_domains, hide_folder_ids,
                    domains_complete=domains_complete, deleted_folder_ids=deleted_folder_ids,
                )
                all_rules.append(classified)
                if classified["is_enabled"] is not False and classified["forwards_externally"] is None:
                    recipients_unknown = True
                    if domains_complete:
                        # The rule was read, but whether it forwards outside the tenant was not.
                        rules_status.update(
                            status="partial", error_class="incomplete_evidence",
                            error="An inbox rule has actions or a forwarding recipient that could not be read.",
                        )

            user_settings, settings_status = settings_read
            if user_settings is not None:
                all_settings.append(
                    {
                        "user_id": user_id,
                        "user_principal_name": user.get("userPrincipalName"),
                        "settings": user_settings,
                    }
                )
            coverage.append(settings_status)
            if (progress is not None and hide_folder_ids is not None
                    and all(row["status"] in {"ok", "skipped"} for row in coverage[first_row:])):
                progress.save(user_id, [domains, user], {
                    "rules": all_rules[first_rule:], "settings": all_settings[first_setting:],
                    "coverage": coverage[first_row:],
                })

        coverage = _one_gap_per_refused_read(coverage)
        rules_incomplete = recipients_unknown or any(
            (row["name"] == "users" or row["name"].partition(":")[0] == "messageRules")
            and row["status"] not in {"ok", "skipped"}
            for row in coverage
        )
        payload["messageRules"] = {"value": all_rules, **({"status": "partial"} if rules_incomplete else {})}
        payload["mailboxSettings"] = {"value": all_settings}
        if users_cut:
            for section in payload.values():
                section.update({"collection_truncated": True, "truncation_reason": coverage[0]["truncation_reason"]})

        # A user without a mailbox is a skipped row, not a failed read, so it does not make the collection partial.
        partial = any(row.get("status") not in {"ok", "skipped"} for row in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=len(all_rules) + len(all_settings),
            message="Mailbox forwarding collection partially completed" if partial else "",
            coverage=coverage,
        )

    def _fetch_users(
        self,
        client: GraphClient | None,
        coverage: list[dict[str, Any]],
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None,
        *,
        limit: int | None,
        page_size: int | None,
    ) -> list[dict[str, Any]]:
        """The users to sweep. ``limit`` counts those that can have a mailbox, because each of them costs two reads."""
        start = time.perf_counter()
        users: list[dict[str, Any]] = []
        mailboxes = 0
        cut = False
        status = "ok"
        error_class: str | None = None
        error: str | None = None
        try:
            if client is None or not hasattr(client, "get_all"):
                raise GraphError("graph client unavailable", request="/users")
            params = {"$select": _USER_SELECT, "$top": str(min(page_size or USER_PAGE_SIZE, USER_PAGE_SIZE))}
            if limit is not None and hasattr(client, "iter_items"):
                raw = client.iter_items("/users", params=params)
            else:
                raw = client.get_all("/users", params=params)
            for user in raw:
                if not isinstance(user, dict) or not user.get("id"):
                    raise TypeError("a row without a user id")
                if _can_have_mailbox(user):
                    if mailboxes == limit:
                        cut = True
                        break
                    mailboxes += 1
                users.append(user)
        except TypeError:
            users = []
            status, error_class, error = "partial", "malformed_response", "The mailbox user list was unreadable."
        except Exception as exc:  # noqa: BLE001
            users = []
            status = "failed"
            error_class, error = _classify_graph_error(exc)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        coverage.append(
            {
                "collector": self.name,
                "type": "graph",
                "name": "users",
                "endpoint": "/users",
                "status": status,
                "item_count": len(users),
                "duration_ms": duration_ms,
                "error_class": error_class,
                "error": error,
            }
        )
        if cut and sampling():
            # The preflight asks whether mailboxes can be read, so its row limit is a sample, not a gap.
            coverage[-1]["bounded_sample"] = True
        elif cut:
            record_truncation(coverage[-1], list_name="users", rows=len(users), limit=limit)
            status, error_class = coverage[-1]["status"], coverage[-1]["error_class"]
        if log_event:
            log_event(
                "collector.endpoint.finished",
                "Collector endpoint request completed",
                {
                    "collector": self.name,
                    "endpoint_name": "users",
                    "status": status,
                    "item_count": len(users),
                    "duration_ms": duration_ms,
                    "error_class": error_class,
                },
            )
        return users

    def _fetch_accepted_domains(
        self,
        client: GraphClient | None,
        coverage: list[dict[str, Any]],
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None,
    ) -> set[str]:
        start = time.perf_counter()
        accepted: set[str] = set()
        status = "ok"
        error_class: str | None = None
        error: str | None = None
        try:
            if client is None or not hasattr(client, "get_all"):
                raise GraphError("graph client unavailable", request="/domains")
            raw = client.get_all("/domains", params={"$select": "id,isVerified"})
            if isinstance(raw, list) and all(
                isinstance(domain, dict) and isinstance(domain.get("id"), str) and domain["id"]
                and type(domain.get("isVerified")) is bool for domain in raw
            ):
                for domain in raw:
                    if domain["isVerified"]:
                        accepted.add(domain["id"].lower())
            else:
                status, error_class, error = "partial", "malformed_response", "The verified domains list was unreadable."
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            error_class, error = _classify_graph_error(exc)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        coverage.append(
            {
                "collector": self.name,
                "type": "graph",
                "name": "domains",
                "endpoint": "/domains",
                "status": status,
                "item_count": len(accepted),
                "duration_ms": duration_ms,
                "error_class": error_class,
                "error": error,
            }
        )
        if log_event:
            log_event(
                "collector.endpoint.finished",
                "Collector endpoint request completed",
                {
                    "collector": self.name,
                    "endpoint_name": "domains",
                    "status": status,
                    "item_count": len(accepted),
                    "duration_ms": duration_ms,
                    "error_class": error_class,
                },
            )
        return accepted

    def _read_mailboxes(
        self,
        client: GraphClient | None,
        mailboxes: list[dict[str, Any]],
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None,
    ) -> Iterator[tuple[tuple[list[dict[str, Any]], dict[str, Any]], tuple[dict[str, Any] | None, dict[str, Any]]]]:
        """The inbox rules and the settings of each user in ``mailboxes``, in that order, each with a coverage row.

        One ``$batch`` request carries the rules of twenty mailboxes and a second one their settings.
        """
        for offset in range(0, len(mailboxes), GRAPH_BATCH_CHUNK_SIZE):
            group = mailboxes[offset : offset + GRAPH_BATCH_CHUNK_SIZE]
            start = time.perf_counter()
            answers = read_endpoints(client, [_rules_path(user["id"]) for user in group], rows=False)
            rules = {
                user["id"]: self._inbox_rules(client, user["id"], answer, start, log_event=log_event)
                for user, answer in zip(group, answers, strict=True)
            }
            # The rules read already shows who has no mailbox; their settings are not requested.
            with_mailbox = [user["id"] for user in group if rules[user["id"]][1].get("reason") != NO_MAILBOX]
            start = time.perf_counter()
            settings = dict(zip(
                with_mailbox, read_endpoints(client, [_settings_path(user_id) for user_id in with_mailbox], rows=False),
                strict=True,
            ))
            for user in group:
                user_id = user["id"]
                yield rules[user_id], self._mailbox_settings(user_id, settings.get(user_id), start)

    def _inbox_rules(
        self,
        client: GraphClient | None,
        user_id: str,
        answer: ObjectRead,
        start: float,
        *,
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        status = "ok"
        error_class: str | None = None
        error: str | None = None
        path = _rules_path(user_id)
        try:
            response = answer.body
            expected_path = urlsplit(GRAPH_ROOT + path).path
            visited: set[str] = set()
            values = []
            while answer.status == STATUS_OK:
                if not isinstance(response, dict) or not isinstance(page_values := response.get("value"), list):
                    raise ValueError("The inbox rule page was unreadable.")
                values.extend(page_values)
                if "@odata.nextLink" not in response:
                    break
                next_link = response["@odata.nextLink"]
                page_cap = getattr(client, "max_pages", None)
                # Every continuation must stay on the mailbox's rule metadata endpoint.
                if (not isinstance(next_link, str) or not graph_host_url(next_link)
                        or urlsplit(next_link).path != expected_path or next_link in visited
                        or (page_cap is not None and len(visited) + 1 >= page_cap)):
                    raise ValueError("The inbox rule list cursor was unreadable.")
                visited.add(next_link)
                response = client.get_json(next_link, full_url=True)
            if not all(isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"] for item in values):
                raise ValueError("An inbox rule identifier was unreadable.")
            rules = values
            if _no_mailbox(answer):
                status = "skipped"
            elif answer.status != STATUS_OK:
                status, error_class, error = "failed", answer.error_class, answer.error
        except ValueError:
            status, error_class, error = "failed", "malformed_response", "The inbox rule list was unreadable."
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            error_class, error = _classify_graph_error(exc)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        coverage_row = {
            "collector": self.name,
            "type": "graph",
            "name": f"messageRules:{user_id}",
            "endpoint": path,
            "status": status,
            "item_count": len(rules),
            "duration_ms": duration_ms,
            "error_class": error_class,
            "error": error,
        }
        if status == "skipped":
            coverage_row["reason"] = NO_MAILBOX
        if log_event:
            log_event(
                "collector.endpoint.finished",
                "Collector endpoint request completed",
                {
                    "collector": self.name,
                    "endpoint_name": f"messageRules:{user_id}",
                    "status": status,
                    "item_count": len(rules),
                    "duration_ms": duration_ms,
                    "error_class": error_class,
                },
            )
        return rules, coverage_row

    def _resolve_hide_folders(
        self, client: GraphClient | None, user_id: str,
    ) -> tuple[set[str] | None, set[str] | None, dict[str, Any]]:
        """IDs of the user's hide-from-user folders, or None when they could not be read.

        Folder metadata only (``$select=id,displayName`` on the top-level list, with ``includeHiddenFolders`` so a
        hidden RSS Feeds folder is listed, and ``$select=id`` on the well-known folders); no message is read. The
        reads go in one ``$batch``, so a refused folder read never counts toward the per-family permission stop that
        guards the user's other reads.
        """
        start = time.perf_counter()
        path = f"/users/{user_id}/mailFolders"
        ids: set[str] | None = set()
        deleted: set[str] | None = set()
        error_class: str | None = None
        error: str | None = None
        try:
            if client is None or not hasattr(client, "get_batch"):
                raise GraphError("graph client unavailable", request=path)
            answers = client.get_batch(
                [{"path": path, "params": {"$select": "id,displayName", "$top": "100", "includeHiddenFolders": "true"}}]
                + [{"path": f"{path}/{name}", "params": {"$select": "id"}} for name in _HIDE_FROM_USER_WELL_KNOWN]
            )
            if not isinstance(answers, list) or len(answers) != 1 + len(_HIDE_FROM_USER_WELL_KNOWN):
                raise GraphError("folder lookup answer incomplete", request=path)
            for index, answer in enumerate(answers):
                status = answer.get("status") if isinstance(answer, dict) else None
                body = answer.get("body") if isinstance(answer, dict) else None
                if status == 200 and isinstance(body, dict) and index == 0 and isinstance(body.get("value"), list):
                    # A first page without a value list is not an empty folder list: it falls through to the failure.
                    folders = body["value"]
                    next_link = body.get("@odata.nextLink")
                    if isinstance(next_link, str) and next_link:
                        folders = folders + list(client.iter_items(next_link))
                    for folder in folders:
                        if isinstance(folder, dict) and str(folder.get("displayName") or "").strip().lower() in _HIDE_FROM_USER_FOLDERS:
                            ids.add(str(folder.get("id") or ""))
                elif status == 200 and isinstance(body, dict) and index > 0 and body.get("id"):
                    ids.add(str(body["id"]))
                    if _HIDE_FROM_USER_WELL_KNOWN[index - 1] == "deleteditems":
                        deleted.add(str(body["id"]))
                elif not (status == 404 and index > 0):  # 404: the mailbox has no such folder (an archive is optional)
                    raise GraphError(
                        str((answer or {}).get("error") or "mail folder not read"),
                        status=status if isinstance(status, int) else None,
                        error_code=(answer or {}).get("error_code"),
                        request=path,
                    )
            ids.discard("")
        except Exception as exc:  # noqa: BLE001
            ids = deleted = None
            error_class, error = _classify_graph_error(exc)
        row: dict[str, Any] = {
            "collector": self.name,
            "type": "graph",
            "name": f"mailFolders:{user_id}",
            "endpoint": path,
            "status": "ok" if ids is not None else "failed",
            "item_count": len(ids or ()),
            "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            "error_class": error_class,
            "error": error,
        }
        if ids is None:
            row["unresolved_user_count"] = 1
        return ids, deleted, row

    def _mailbox_settings(
        self, user_id: str, answer: ObjectRead | None, start: float,
    ) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        """The settings kept from one answer; ``None`` for an answer means that the user has no mailbox."""
        row: dict[str, Any] = {
            "collector": self.name,
            "type": "graph",
            "name": f"mailboxSettings:{user_id}",
            "endpoint": _settings_path(user_id),
            "status": "ok",
            "item_count": 0,
            "duration_ms": round((time.perf_counter() - start) * 1000, 2) if answer else 0.0,
            "error_class": None,
            "error": None,
        }
        if answer is None or _no_mailbox(answer):
            row.update(status="skipped", reason=NO_MAILBOX)
            return None, row
        if answer.status != STATUS_OK:
            row.update(status="failed", error_class=answer.error_class, error=answer.error)
            return None, row
        if not isinstance(answer.body, dict):
            row.update(status="failed", error_class="malformed_response", error="The mailbox settings were unreadable.")
            return None, row
        row["item_count"] = 1
        return minimise_mailbox_settings(answer.body), row


NO_MAILBOX = "no_mailbox"
# A read refused for the run's credential (the permission is not granted). A folder read is then not retried per user.
_REFUSAL_CLASSES = frozenset({"insufficient_permissions", "unauthenticated", "permission_stop"})
# Mailboxes that must all be refused alike before their rows become one (see ``_one_gap_per_refused_read``).
_REFUSED_MAILBOXES = 10
_NO_MAILBOX_CODES = frozenset({"mailboxnotenabledforrestapi", "errornonexistentmailbox"})


def _one_gap_per_refused_read(coverage: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The rows of a sweep, with one row for a read that was refused for every mailbox.

    A missing grant refuses each mailbox alike, and a row for each would raise a finding for each. Once one mailbox was
    read, the rows stay: an app can be limited to some mailboxes, and then it matters which ones were not read.
    """
    for name, endpoint in (("messageRules", _rules_path("{id}")), ("mailboxSettings", _settings_path("{id}"))):
        rows = [row for row in coverage if row["name"].startswith(f"{name}:") and row["status"] != "skipped"]
        classes = {row["error_class"] if row["status"] == "failed" else None for row in rows}
        if len(rows) < _REFUSED_MAILBOXES or len(classes) != 1 or not classes <= _REFUSAL_CLASSES:
            continue
        gap = {
            **rows[0], "name": name, "endpoint": endpoint, "unread_mailbox_count": len(rows),
            "duration_ms": round(sum(row["duration_ms"] for row in rows), 2),
            "error": f"Refused for all {len(rows)} mailboxes. The first answer: {rows[0]['error']}",
        }
        first, merged = rows[0], {id(row) for row in rows}
        coverage = [gap if row is first else row for row in coverage if row is first or id(row) not in merged]
    return coverage


def _no_mailbox(answer: ObjectRead) -> bool:
    """Graph's answer for a mail-enabled user with no Exchange Online mailbox (a 404 with a named code)."""
    return answer.status == STATUS_NOT_FOUND and str(answer.error_code or "").lower() in _NO_MAILBOX_CODES


def _can_have_mailbox(user: dict[str, Any]) -> bool:
    """Whether the user has a mail address of this tenant. A B2B guest's mail is its home address."""
    return bool(user.get("mail")) and str(user.get("userType") or "").strip().lower() != "guest"


def _rules_path(user_id: str) -> str:
    return f"/users/{user_id}/mailFolders/inbox/messageRules"


def _settings_path(user_id: str) -> str:
    return f"/users/{user_id}/mailboxSettings"


def _needs_folder_resolution(rule: dict[str, Any]) -> bool:
    actions = rule.get("actions") if isinstance(rule, dict) else None
    if not isinstance(actions, dict):
        return False
    target = str(actions.get("moveToFolder") or "").strip().lower()
    return bool(target) and target not in _HIDE_FROM_USER_FOLDERS and not target.endswith(":\\rss feeds")


def _classify_message_rule(
    rule: dict[str, Any],
    user: dict[str, Any],
    accepted_domains: Iterable[str],
    hide_folder_ids: set[str] | None = frozenset(),
    *,
    domains_complete: bool = True,
    deleted_folder_ids: set[str] | None = None,
) -> dict[str, Any]:
    accepted_set = {item.lower() for item in accepted_domains}
    raw_actions, raw_conditions = rule.get("actions"), rule.get("conditions", {})
    actions = raw_actions if isinstance(raw_actions, dict) else {}
    conditions = raw_conditions if isinstance(raw_conditions, dict) else {}

    forwards_to: list[str] = []
    # Set when a recipient has no SMTP address (an Exchange legacy "/o=" address, say) or the actions are unreadable.
    recipient_unread = not isinstance(raw_actions, dict)
    for action_key in ("forwardTo", "forwardAsAttachmentTo", "redirectTo"):
        entries = actions.get(action_key)
        if entries is not None and not isinstance(entries, list):
            recipient_unread = True
            continue
        for entry in entries or []:
            recipient = entry.get("emailAddress") if isinstance(entry, dict) else None
            if not isinstance(recipient, dict):
                recipient = {}
            # Fall back to ``name`` if Graph stuffed the angle-bracket form there.
            email = _extract_smtp(recipient.get("address")) or _extract_smtp(recipient.get("name"))
            if email:
                forwards_to.append(email)
            else:
                recipient_unread = True

    # Without the full domain list no address can be called external or internal.
    judged = forwards_to if domains_complete else []
    external_recipients = [address for address in judged if not _is_accepted_address(address, accepted_set)]
    internal_recipients = [address for address in judged if _is_accepted_address(address, accepted_set)]
    recipients_unknown = recipient_unread or bool(forwards_to and not domains_complete)
    forwards_externally = True if external_recipients else None if recipients_unknown else False
    forwards_internally = True if internal_recipients else None if recipients_unknown else False

    move_target = str(actions.get("moveToFolder") or "").strip().lower()
    delete_action = bool(actions.get("delete") or actions.get("permanentDelete"))
    hide_from_user = (
        move_target in _HIDE_FROM_USER_FOLDERS
        or delete_action
        or move_target.endswith(":\\rss feeds")
    )
    hide_state = "resolved"
    if not isinstance(raw_actions, dict):
        hide_from_user, hide_state = None, "unknown"
    elif not hide_from_user and _needs_folder_resolution(rule):
        if hide_folder_ids is None:
            # The folder ID could not be resolved: the rule is not reported as clean (R006).
            hide_from_user, hide_state = None, "unknown"
        elif str(actions.get("moveToFolder")).strip() in hide_folder_ids:
            hide_from_user = True

    suppresses = graph_security_sender_suppressed(
        raw_actions, raw_conditions, rule.get("exceptions", {}),
        accepted_set if domains_complete else None, deleted_folder_ids,
    )
    return minimise_graph_inbox_rule({
        "rule_id": str(rule.get("id") or ""),
        "user_id": user.get("id"),
        "user_principal_name": user.get("userPrincipalName"),
        "user_mail": user.get("mail"),
        "display_name": rule.get("displayName"),
        "is_enabled": rule.get("isEnabled") if type(rule.get("isEnabled")) is bool else None,
        "sequence": rule.get("sequence"),
        "actions": actions,
        "conditions": conditions,
        "forwards_to": forwards_to,
        "forwards_externally": forwards_externally,
        "forwards_internally": forwards_internally,
        "forwards_externally_state": "unknown" if forwards_externally is None else "resolved",
        "external_recipients": sorted(external_recipients),
        "internal_recipients": sorted(internal_recipients),
        "move_to_folder": actions.get("moveToFolder"),
        "delete_action": delete_action,
        "hide_from_user": hide_from_user,
        "hide_from_user_state": hide_state,
        "limited_to_named_senders": _limited_to_named_senders(conditions),
        SECURITY_SENDER_SUPPRESSED: suppresses,
    })


def _is_accepted_address(address: str, accepted: set[str]) -> bool:
    if "@" not in address:
        return False
    domain = address.rsplit("@", 1)[-1].lower()
    return domain in accepted


def _extract_smtp(raw: Any) -> str:
    """Best-effort extraction of an SMTP address from a Graph emailAddress payload.

    Tolerates:
    - ``"Alice" <alice@example.com>`` display-name form
    - bare SMTP with surrounding whitespace
    - mixed case (lowercased on return so accepted-domain comparison is stable)
    - ``None`` and non-string inputs

    Returns an empty string when no SMTP-like substring is found.
    """
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text:
        return ""
    if "<" in text and ">" in text:
        start = text.rfind("<")
        end = text.rfind(">")
        if start < end:
            text = text[start + 1 : end].strip()
    # Strip a possible "mailto:" scheme before validating.
    if text.lower().startswith("mailto:"):
        text = text[len("mailto:") :].strip()
    if "@" not in text:
        return ""
    return text.lower()


def _limited_to_named_senders(conditions: dict[str, Any]) -> bool:
    """Whether the rule acts only on mail from given addresses or domains. Unreadable senders do not limit it."""
    addresses, words = conditions.get("fromAddresses"), conditions.get("senderContains")
    if isinstance(addresses, list) and addresses and all(
        isinstance(entry, dict) and isinstance(address := entry.get("emailAddress"), dict)
        and rule_sender_address(address.get("address"))
        for entry in addresses
    ):
        return True
    return isinstance(words, list) and bool(words) and all(
        isinstance(word, str) and _SENDER_DOMAIN.search(word) for word in words
    )
