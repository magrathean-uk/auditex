"""Read-only command guard shared by the m365 CLI, PowerShell and Microsoft365DSC adapters.

Every adapter calls :func:`check_command` before it starts a process, so a string that is not on
the read allowlist never reaches ``subprocess``. The check is a syntactic allowlist, not a
PowerShell parser: it fails closed on anything it cannot classify. The authoritative read-only
boundary is still the read-only role and scopes granted to the auditor; this guard stops a
mistyped or injected write verb from being tried at all and makes the refusal visible in the
audit log.

Allowed:

* ``m365``: the last command word is ``list``, ``get`` or ``status``, or the command is an
  ``outlook report <name>`` usage report. The executable must be ``m365``.
* PowerShell: every command at a command position is ``Get-*``, one of a small set of
  read-shaping pipeline cmdlets (``Select-Object``, ``Where-Object``, ``Sort-Object``,
  ``Measure-Object``, ``ConvertTo-Json`` and so on) or ``Search-UnifiedAuditLog``. Comments,
  backtick escapes, redirection, here-strings, static member access (``::``), the call operator
  on anything but a script block, subexpressions inside double-quoted strings, method calls
  other than a few string helpers and a member name set apart from its dot are refused, because each
  can hide or run another command. ``foreach`` is only the loop, never the ``ForEach-Object`` alias.
  ``CONTENT_CMDLET_DENY`` then refuses the ``Get-*`` cmdlets that return message, chat, event,
  attachment or file content (Microsoft Graph, Exchange, PnP and the local file system), with Graph
  pattern rules: any ``Get-Mg*Attachment*``, any ``Get-Mg*Content`` and one noun rule per REST content path
  (messages, events, OneNote, group threads and posts, list items, site pages, To Do tasks). A Graph cmdlet's
  ``-ExpandProperty`` or ``-Property`` may not name a content property (``GRAPH_CONTENT_PROPERTIES``).
* Microsoft365DSC: the PowerShell rules plus ``Export-M365DSCConfiguration``, the one export
  cmdlet that reads the tenant (it writes only local files).
* SharePoint admin REST (``sharepoint_admin_request_violation``): the opt-in ``sharepoint_admin``
  collector sends one request, ``GET https://<tenant>-admin.sharepoint.com/_api/SPO.Tenant``, with no
  body, no query and only the Authorization, Accept and User-Agent headers. Any other verb, host,
  path, query, header or body is refused before a token is attached or the network is touched.

Both languages are checked as plain ASCII: any non-ASCII character or control character other
than tab, line feed and carriage return is refused, because the CLI and PowerShell parsers treat
Unicode quotes, dashes and line breaks differently from this check. ``\r`` ends a statement
like ``\n``. The m365 check also parses the options: after the command words every token must be
a known option, or the value of a known value option, so the CLI parser cannot read a later bare
word (or ``--``) as part of the command.
"""
from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePath

from ..secret_hygiene import redact_text

M365_READ_VERBS = frozenset({"list", "get", "status"})
M365_REPORT_PREFIX = ("outlook", "report")
# Options the shipped read commands use. Anything else after the command words is refused, so a token
# the m365 parser would read as part of the command can never hide behind an option.
M365_VALUE_OPTIONS = frozenset({"--output", "-o", "--period", "--top"})
M365_FLAG_OPTIONS = frozenset({"--help", "-h", "--verbose", "--debug"})

POWERSHELL_READ_VERB = "get"
POWERSHELL_READ_COMMANDS = frozenset(
    {
        "select-object",
        "where-object",
        "sort-object",
        "measure-object",
        "convertto-json",
        "convertfrom-json",
        "out-null",
        "format-list",
        "format-table",
        "search-unifiedauditlog",
    }
)
DSC_READ_COMMANDS = frozenset({"export-m365dscconfiguration"})
POWERSHELL_LANGUAGE_WORDS = frozenset({"if", "elseif", "else", "foreach"})
# What must follow each of them. After a pipe, or before anything else, PowerShell reads the word as a command name.
_LANGUAGE_WORD_FOLLOWERS = {"if": "(", "elseif": "(", "else": "{", "foreach": "("}

# Cmdlets that return message, chat, event, attachment or file content. The verb allow-list accepts
# every ``Get-<noun>``, so these are refused by name, case-insensitively and after any module prefix
# (``Microsoft.Graph.Mail\Get-MgUserMessage``). ``Get-MgBeta*`` names are judged as their v1.0
# equivalent. Metadata reads stay allowed: message traces, message and inbox rules, service
# announcement messages, mailbox and drive item properties.
#
# Exchange: no Exchange Online ``Get-*`` cmdlet returns a message body; the content cmdlets use other
# verbs (``Export-``, ``Preview-``, ``Search-Mailbox``, ``New-MailboxExportRequest``) and the verb
# allow-list already refuses them. They are listed anyway so the intent survives a future verb
# change. ``Get-QuarantineMessageHeader`` and ``Get-Message`` return raw message headers.
#
# Local files: ``Get-Content``, ``Get-Item``, ``Get-ChildItem`` and the item-property cmdlets read the
# auditor's own file system, registry and environment (``env:``), where credentials live; no
# shipped collector needs them.
CONTENT_CMDLET_DENY = frozenset(
    {
        # Microsoft Graph mail
        "get-mgusermessage",
        "get-mgusermessagedelta",
        "get-mgusermailfoldermessage",
        "get-mgusermailfoldermessagedelta",
        "get-mgusermailfolderchildfoldermessage",
        "get-mgusermailfolderchildfoldermessagedelta",
        # Microsoft Graph Teams chats and channels
        "get-mgchatmessage",
        "get-mgchatmessagedelta",
        "get-mgchatmessagereply",
        "get-mgchatmessagereplydelta",
        "get-mguserchatmessage",
        "get-mguserchatmessagedelta",
        "get-mguserchatmessagereply",
        "get-mgteamchannelmessage",
        "get-mgteamchannelmessagedelta",
        "get-mgteamchannelmessagereply",
        "get-mgteamchannelmessagereplydelta",
        "get-mgteamprimarychannelmessage",
        "get-mgteamprimarychannelmessagereply",
        "get-mgallchatmessage",
        "get-mgteamchannelallmessage",
        # Microsoft Graph group conversations
        "get-mggroupthread",
        "get-mggroupthreadpost",
        "get-mggroupconversation",
        "get-mggroupconversationthread",
        "get-mggroupconversationthreadpost",
        # Microsoft Graph calendars
        "get-mguserevent",
        "get-mgusereventdelta",
        "get-mgusereventinstance",
        "get-mgusercalendarevent",
        "get-mgusercalendareventdelta",
        "get-mgusercalendareventinstance",
        "get-mgusercalendarview",
        "get-mgusercalendarcalendarview",
        "get-mgusercalendargroupcalendarevent",
        "get-mgusercalendargroupcalendarview",
        "get-mggroupevent",
        "get-mggroupeventdelta",
        "get-mggroupeventinstance",
        "get-mggroupcalendarevent",
        "get-mggroupcalendarview",
        # Microsoft Graph files (``Get-Mg*Content`` also covers the named ones)
        "get-mgdriveitemcontent",
        "get-mguserdriveitemcontent",
        # Exchange Online
        "get-quarantinemessageheader",
        "get-message",
        "export-message",
        "export-quarantinemessage",
        "preview-quarantinemessage",
        "export-mailbox",
        "search-mailbox",
        "new-mailboxexportrequest",
        # PnP PowerShell (SharePoint and OneDrive files and list rows)
        "get-pnpfile",
        "get-pnpfilecontent",
        "get-pnplistitem",
        "get-pnppage",
        # Local file system, registry and environment
        "get-content",
        "get-item",
        "get-childitem",
        "get-itemproperty",
        "get-itempropertyvalue",
        # Local session state and secrets: variables (env: among them), drives, clipboard, history, secret stores
        # and cached tokens
        "get-variable",
        "get-psdrive",
        "get-clipboard",
        "get-history",
        "get-secret",
        "get-azaccesstoken",
        # Local files and logs read whole by a metadata-shaped cmdlet
        "get-filehash",
        "get-pfxcertificate",
        "get-authenticodesignature",
        "get-winevent",
        "get-eventlog",
    }
)
_GRAPH_PREFIX = "get-mg"
_GRAPH_BETA_PREFIX = "get-mgbeta"
# Graph pattern rules, one per content path rule the API inventory applies to REST reads (``_CONTENT_PATHS`` in
# api_inventory.py), matched against the cmdlet name after ``get-mg``: mail, chat and channel messages, calendar events
# and views, OneNote, group threads, conversations and posts, SharePoint list items and pages, and To Do tasks.
_GRAPH_CONTENT_NOUN = re.compile(
    r"^(?:"
    r"user(?:mailfolder(?:childfolder)?)?message(?!rule)"
    r"|.*(?:chat|channel|channelall|pinned)message"
    r"|(?:user|group)(?:calendar\w*?)?(?:event|calendarview)"
    r"|.*onenote"
    r"|group(?:thread|conversation)"
    r"|.*inreplyto"
    r"|.*listitem"
    r"|.*sitepage"
    r"|.*todolisttask"
    r")"
)
# Navigation properties and fields that carry content when a Graph cmdlet inlines them with -ExpandProperty (alias
# -Expand) or selects them with -Property (alias -Select); the REST equivalents are _CONTENT_EXPAND_FIELDS and
# _CONTENT_SELECT_FIELDS in api_inventory.py, plus the chat preview, list item fields and To Do tasks.
GRAPH_CONTENT_PROPERTIES = frozenset(
    {
        "body", "bodypreview", "uniquebody", "content", "messages", "message", "lastmessagepreview", "attachments",
        "events", "posts", "threads", "conversations", "items", "fields", "pages", "tasks", "replies",
        "hostedcontents", "pinnedmessages", "calendarview", "onenote",
    }
)
_GRAPH_PROPERTY_PARAMETERS = ("expandproperty", "property", "select")
_PROPERTY_NAME = re.compile(r"[A-Za-z_]+")
POWERSHELL_READ_METHODS = frozenset(
    {"tostring", "tolower", "toupper", "trim", "contains", "startswith", "endswith"}
)

ADAPTER_KINDS = ("m365_cli", "powershell_graph", "m365dsc")
REFUSED_ERROR_CLASS = "command_refused"


_MAX_REASON_LENGTH = 160


class CommandRefused(ValueError):
    """The command is not on the read allowlist; nothing was executed.

    The reason is written to the audit log and shown to callers, and it can quote a word from the
    refused command, so it is redacted and clipped first.
    """

    def __init__(self, reason: str, *, adapter: str) -> None:
        safe = redact_text(reason)
        if len(safe) > _MAX_REASON_LENGTH:
            safe = safe[: _MAX_REASON_LENGTH - 3] + "..."
        super().__init__(safe)
        self.reason = safe
        self.adapter = adapter


class VettedCommand(str):
    """A PowerShell script an adapter has already checked and then wrapped.

    The Microsoft365DSC adapter checks the caller's command, then wraps it in a module-version
    guard (``Import-Module``/``Invoke-Expression``) that the read allowlist would refuse. The
    wrapper marks the wrapped text with this type so ``PowerShellGraphAdapter.run`` does not
    check it a second time; ``vetted_text`` is what the audit log records instead.
    """

    vetted_text: str
    source_adapter: str
    command_words: tuple[str, ...]

    def __new__(
        cls,
        value: str,
        *,
        vetted_text: str,
        source_adapter: str,
        command_words: tuple[str, ...] = (),
    ) -> VettedCommand:
        item = super().__new__(cls, value)
        item.vetted_text = vetted_text
        item.source_adapter = source_adapter
        item.command_words = tuple(command_words)
        return item


@dataclass(frozen=True)
class CommandClass:
    """What the guard made of one command string."""

    adapter: str
    read_only: bool
    words: tuple[str, ...]
    reason: str | None = None

    @property
    def family(self) -> str:
        return " ".join(self.words)


@dataclass(frozen=True)
class _Token:
    kind: str  # "op", "word", "string" or "var"
    text: str
    start: int
    end: int


# Plain variables only (``$name``, ``$_``, ``$null``, ``$true`` and the ``$?``, ``$$``, ``$^`` automatics). A braced
# variable (``${env:X}``, ``${function:Name}``) and a scope or drive qualifier (``$env:``, ``$global:``, ``$using:``,
# ``$function:``) are refused: they read the auditor's own environment, where credentials live, or run a function.
_VAR = re.compile(r"\$(?:[A-Za-z_]\w*|[?$^])")
_QUALIFIED_VAR = re.compile(r"\$(?:\{|[A-Za-z_]\w*:)")
_SPLAT = re.compile(r"@[A-Za-z_]\w*")
_WORD = re.compile(r"[^\s|;{}()\[\],=&<>'\"$@`#]+")
_NOUN = re.compile(r"[a-z][a-z0-9]*")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_M365_WORD = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_DYNAMIC_MEMBER_FOLLOWERS = frozenset("'\"$([{@")
_OPENERS = frozenset({"@{", "{", "(", "$(", "@(", "["})
_CLOSERS = frozenset({"}", ")", "]"})
_SEPARATORS = frozenset({"|", ";", "\n", "{", "}", "(", "$(", "@(", "&&", "||", "&", "="})


def _require_plain_text(command: str, adapter: str) -> None:
    """Refuse non-ASCII and control characters (other than tab, LF and CR) anywhere in a command."""
    for character in command:
        code = ord(character)
        if code > 126 or (code < 32 and character not in "\t\n\r"):
            raise CommandRefused(f"character U+{code:04X} is not allowed in a command", adapter=adapter)


def _tokenize(script: str, adapter: str) -> list[_Token]:
    tokens: list[_Token] = []
    i = 0
    n = len(script)

    def refuse(reason: str) -> None:
        raise CommandRefused(reason, adapter=adapter)

    def add(kind: str, text: str, start: int, end: int) -> None:
        tokens.append(_Token(kind, text, start, end))

    while i < n:
        ch = script[i]
        if ch in " \t":
            i += 1
        elif ch in "\r\n":
            add("op", "\n", i, i + 1)  # PowerShell ends a statement at CR as well as LF
            i += 1
        elif ch == "#":
            refuse("comments are not allowed")
        elif ch == "`":
            refuse("backtick escapes are not allowed")
        elif ch in "<>":
            refuse("redirection and block comments are not allowed")
        elif ch in "'\"":
            end = _string_end(script, i, adapter)
            body = script[i + 1 : end]
            if ch == '"' and ("$(" in body or "`" in body):
                refuse("subexpressions and escapes inside double-quoted strings are not allowed")
            if ch == '"' and _QUALIFIED_VAR.search(body):
                refuse("braced, scoped and drive variables are not allowed")
            add("string", script[i : end + 1], i, end + 1)
            i = end + 1
        elif ch == "@":
            following = script[i + 1 : i + 2]
            if following in ("'", '"'):
                refuse("here-strings are not allowed")
            if following in ("(", "{"):
                add("op", "@" + following, i, i + 2)
                i += 2
                continue
            match = _SPLAT.match(script, i)
            if match is None:
                refuse("unsupported @ syntax")
            add("var", match.group(0), i, match.end())
            i = match.end()
        elif ch == "$":
            if script[i + 1 : i + 2] == "(":
                add("op", "$(", i, i + 2)
                i += 2
                continue
            if _QUALIFIED_VAR.match(script, i):
                refuse("braced, scoped and drive variables are not allowed")
            match = _VAR.match(script, i)
            if match is None:
                refuse("unsupported variable syntax")
            add("var", match.group(0), i, match.end())
            i = match.end()
        elif ch == "&":
            if script[i + 1 : i + 2] == "&":
                add("op", "&&", i, i + 2)
                i += 2
                continue
            rest = script[i + 1 :].lstrip(" \t")
            if not rest.startswith("{"):
                refuse("the call operator may only run a script block")
            add("op", "&", i, i + 1)
            i += 1
        elif ch == "|":
            if script[i + 1 : i + 2] == "|":
                add("op", "||", i, i + 2)
                i += 2
            else:
                add("op", "|", i, i + 1)
                i += 1
        elif ch in ";{}()[],=":
            add("op", ch, i, i + 1)
            i += 1
        else:
            match = _WORD.match(script, i)
            if match is None:  # pragma: no cover - the character classes above are exhaustive
                refuse(f"unsupported character {ch!r}")
            word = match.group(0)
            if "::" in word:
                refuse("static member access is not allowed")
            if word.endswith(".") and script[match.end() : match.end() + 1] in _DYNAMIC_MEMBER_FOLLOWERS and match.end() < n:
                refuse("dynamic member access is not allowed")
            add("word", word, i, match.end())
            i = match.end()
    return tokens


def _string_end(script: str, start: int, adapter: str) -> int:
    quote = script[start]
    i = start + 1
    n = len(script)
    while i < n:
        if script[i] == quote:
            if script[i + 1 : i + 2] == quote:  # doubled quote is an escaped quote
                i += 2
                continue
            return i
        i += 1
    raise CommandRefused("unterminated string", adapter=adapter)


def _is_content_cmdlet(word: str) -> bool:
    """Whether ``word`` names a cmdlet on ``CONTENT_CMDLET_DENY`` or matches a Graph content pattern."""
    cmdlet = word.lower().rsplit("\\", 1)[-1]
    if cmdlet.startswith(_GRAPH_BETA_PREFIX):
        cmdlet = _GRAPH_PREFIX + cmdlet[len(_GRAPH_BETA_PREFIX) :]
    if cmdlet in CONTENT_CMDLET_DENY:
        return True
    if not cmdlet.startswith(_GRAPH_PREFIX):
        return False
    # Graph pattern rules: every attachment cmdlet, every ``/content`` download (``*Content``) and the content nouns.
    noun = cmdlet[len(_GRAPH_PREFIX) :]
    return "attachment" in cmdlet or cmdlet.endswith("content") or _GRAPH_CONTENT_NOUN.match(noun) is not None


def _graph_property_parameter(word: str) -> bool:
    """Whether ``word`` is -ExpandProperty, -Property or an alias or unambiguous-prefix spelling of either."""
    if not word.startswith("-") or len(word) < 2:
        return False
    name = word[1:].lower().split(":", 1)[0]
    return any(parameter.startswith(name) for parameter in _GRAPH_PROPERTY_PARAMETERS)


def _graph_property_values(tokens: list[_Token], index: int) -> tuple[list[str], bool]:
    """Property names given to the parameter at ``tokens[index]``, and whether any value is not a literal.

    Handles ``-P a,b``, ``-P:a,b``, ``-P:'a'``, ``-P 'a'`` and ``-P @('a')``; a nested OData projection such as
    ``items($expand=fields)`` yields every name in it. A variable, a double-quoted string that holds one, an
    expression in brackets and a value put together from several parts cannot be judged, so they are reported.
    """
    values: list[str] = []
    unresolved = False
    depth = 0
    _, _, inline = tokens[index].text.partition(":")
    if inline:
        values.append(inline)
    previous = tokens[index]
    value_before = bool(inline)
    for token in tokens[index + 1 :]:
        if token.kind == "op":
            if token.text in {"@(", "("}:
                depth += 1
            elif token.text == ")":
                if not depth:
                    break
                depth -= 1
            elif token.text == "\n" and previous.text == ",":
                continue  # the list goes on after a comma at the end of a line
            elif token.text in {"{", "@{", "$(", "["} or (depth and token.text not in {",", ";", "\n"}):
                unresolved = True
                break
            elif not depth and token.text != ",":
                break
            value_before = False
        else:
            if token.kind == "word" and not depth and token.text.startswith("-"):
                break
            if value_before and token.start == previous.end:
                unresolved = True
            if token.kind == "var" or (token.text.startswith('"') and "$" in token.text):
                unresolved = True
            elif depth and token.kind == "word":
                unresolved = True  # a bare word in brackets is an operator or a command, never a name
            else:
                values.append(token.text)
            value_before = True
        previous = token
    names = [name.lower() for value in values for name in _PROPERTY_NAME.findall(value)]
    return names, unresolved


def _allowed_word(word: str, extra: frozenset[str]) -> bool:
    lowered = word.lower()
    if _is_content_cmdlet(lowered):
        return False
    if _NUMBER.fullmatch(lowered):
        return True  # a bare number is an expression, not a command
    if lowered in POWERSHELL_LANGUAGE_WORDS or lowered in POWERSHELL_READ_COMMANDS or lowered in extra:
        return True
    verb, separator, noun = lowered.partition("-")
    return bool(separator) and verb == POWERSHELL_READ_VERB and _NOUN.fullmatch(noun) is not None


def _language_word_in_place(tokens: list[_Token], index: int) -> bool:
    """Whether the language word at ``tokens[index]`` opens its statement: not after a pipe, and before its bracket."""
    def text(step: int) -> str:
        at = index + step
        while 0 <= at < len(tokens) and tokens[at].text == "\n":
            at += step
        return tokens[at].text if 0 <= at < len(tokens) else ""

    return text(-1) != "|" and text(1) == _LANGUAGE_WORD_FOLLOWERS[tokens[index].text.lower()]


def _after_foreach_in(tokens: list[_Token], index: int) -> bool:
    """Whether ``tokens[index]`` follows ``foreach ($name in``, where PowerShell runs a command as it does after a pipe."""
    before = [token for token in tokens[:index] if token.text != "\n"][-4:]
    return (len(before) == 4 and before[3].text.lower() == "in" and before[2].kind == "var" and before[1].text == "("
            and before[0].text.lower() == "foreach")


def _command_words(script: str, adapter: str, extra: frozenset[str]) -> list[str]:
    """Words at a command position; raises CommandRefused for the first one that is not a read."""
    tokens = _tokenize(script, adapter)
    commands: list[str] = []
    # Open brackets, innermost last: a word before '=' is a key only directly inside an @{ } hashtable literal.
    brackets: list[str] = []
    # The command each open bracket level belongs to, outermost first: a command nested in an argument does not replace
    # the one whose argument it is.
    running = [""]
    for index, token in enumerate(tokens):
        previous = tokens[index - 1] if index else None
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if token.kind == "op" and token.text in _OPENERS:
            brackets.append(token.text)
            running.append(running[-1])
        elif token.kind == "op" and token.text in _CLOSERS and brackets:
            brackets.pop()
            running.pop()
        if token.kind == "op" and token.text == "(" and previous is not None:
            # A method call is a word containing "." glued to "("; only a few string helpers are reads.
            if previous.kind == "word" and "." in previous.text and previous.end == token.start:
                method = previous.text.rsplit(".", 1)[1].lower()
                if method not in POWERSHELL_READ_METHODS:
                    raise CommandRefused(f"method call .{method or '()'} is not a read", adapter=adapter)
        current = running[-1]
        if token.kind == "var" and token.text.startswith("@") and current.startswith(_GRAPH_PREFIX):
            # A splat can carry -ExpandProperty or -Property values the guard cannot see.
            raise CommandRefused("a splatted argument to a Graph cmdlet is not allowed", adapter=adapter)
        if token.kind != "word":
            continue
        if token.text.endswith("."):
            # PowerShell allows white space after the dot, so the member named next would be judged as a plain word.
            raise CommandRefused("a member name must follow its dot directly", adapter=adapter)
        at_command = (previous is None or (previous.kind == "op" and previous.text in _SEPARATORS)
                      or _after_foreach_in(tokens, index))
        if not at_command:
            if current.startswith(_GRAPH_PREFIX) and _graph_property_parameter(token.text):
                names, unresolved = _graph_property_values(tokens, index)
                if unresolved:
                    raise CommandRefused(f"{token.text} must name literal properties", adapter=adapter)
                content = sorted(set(names) & GRAPH_CONTENT_PROPERTIES)
                if content:
                    raise CommandRefused(f"{token.text} {content[0]} inlines content", adapter=adapter)
            continue
        # A hashtable key sits directly inside @{ } at the start of an entry (after ';' or a line break); a word
        # after '=' is the entry's value, and a bare word there is a command.
        in_hashtable = bool(brackets) and brackets[-1] == "@{"
        at_key = previous is not None and previous.kind == "op" and previous.text in {";", "\n"}
        if in_hashtable and at_key and following is not None and following.kind == "op" and following.text == "=":
            continue
        # Anywhere else a bare word before '=' is a command: pwsh passes '=' to it as an argument. An assignment
        # target is always a $variable, never a word.
        if not _allowed_word(token.text, extra):
            raise CommandRefused(f"{token.text} is not on the read allowlist", adapter=adapter)
        if token.text.lower() in POWERSHELL_LANGUAGE_WORDS:
            if not _language_word_in_place(tokens, index):
                raise CommandRefused(f"{token.text} is not a statement here", adapter=adapter)
        elif not _NUMBER.fullmatch(token.text):  # a bare number is an expression, not a cmdlet
            commands.append(token.text)
            running[-1] = token.text.lower().rsplit("\\", 1)[-1]
    return commands


def check_powershell_command(script: str, *, adapter: str = "powershell_graph") -> tuple[str, ...]:
    """Cmdlets used by a read-only PowerShell script, or CommandRefused."""
    _require_plain_text(script, adapter)
    if not script.strip():
        raise CommandRefused("command is empty", adapter=adapter)
    extra = DSC_READ_COMMANDS if adapter == "m365dsc" else frozenset()
    words = tuple(_command_words(script, adapter, extra))
    if not words:
        # A bare expression reads nothing from the tenant; it can only print local state.
        raise CommandRefused("the command runs no read cmdlet", adapter=adapter)
    return words


def _m365_argv(command: str | list[str], adapter: str) -> list[str]:
    if isinstance(command, str):
        _require_plain_text(command, adapter)
        try:
            argv = shlex.split(command)
        except ValueError as exc:
            raise CommandRefused(f"command could not be parsed: {exc}", adapter=adapter) from exc
    else:
        argv = [str(item) for item in command]
        _require_plain_text(" ".join(argv), adapter)
    if not argv:
        raise CommandRefused("command is empty", adapter=adapter)
    if PurePath(argv[0]).name != "m365":
        raise CommandRefused("the executable is not m365", adapter=adapter)
    return argv


def _m365_split(argv: list[str]) -> tuple[list[str], list[str]]:
    """Command words (the leading tokens before the first option) and the tokens after them."""
    words: list[str] = []
    for item in argv[1:]:
        if item.startswith("-"):
            break
        words.append(item)
    return words, argv[1 + len(words) :]


def _check_m365_options(options: list[str], adapter: str) -> None:
    """Every token after the command words must be a known option or the value of a known value option.

    The m365 parser resolves the command from the bare words it finds, wherever they sit, so a stray
    word after an option (or after ``--``) could extend ``spo list`` into ``spo list remove``.
    """
    index = 0
    while index < len(options):
        token = options[index]
        if token == "--" or not token.startswith("-"):
            raise CommandRefused(f"unexpected token {token!r} after the command words", adapter=adapter)
        name, equals, value = token.partition("=")
        if name in M365_FLAG_OPTIONS:
            if equals:
                raise CommandRefused(f"option {name} takes no value", adapter=adapter)
            index += 1
        elif name in M365_VALUE_OPTIONS:
            if equals:
                if not value:
                    raise CommandRefused(f"option {name} needs a value", adapter=adapter)
                index += 1
            else:
                following = options[index + 1] if index + 1 < len(options) else ""
                if not following or following.startswith("-"):
                    raise CommandRefused(f"option {name} needs a value", adapter=adapter)
                index += 2
        else:
            raise CommandRefused(f"option {name} is not allowed", adapter=adapter)


def m365_command_words(command: str | list[str]) -> list[str]:
    """Command words of an m365 call without judging them; empty when the text is not an m365 call."""
    try:
        return _m365_split(_m365_argv(command, "m365_cli"))[0]
    except CommandRefused:
        return []


def check_m365_command(command: str | list[str], *, adapter: str = "m365_cli") -> tuple[str, ...]:
    """Command words of a read-only m365 CLI call, or CommandRefused."""
    words, options = _m365_split(_m365_argv(command, adapter))
    if not words:
        raise CommandRefused("no m365 command was given", adapter=adapter)
    for word in words:
        if not _M365_WORD.fullmatch(word):
            raise CommandRefused(f"command word {word!r} is not a plain word", adapter=adapter)
    _check_m365_options(options, adapter)
    lowered = tuple(word.lower() for word in words)
    if lowered[-1] in M365_READ_VERBS:
        return tuple(words)
    if len(lowered) >= 3 and lowered[:2] == M365_REPORT_PREFIX:
        return tuple(words)
    raise CommandRefused(f"m365 {' '.join(words)} does not end in list, get or status", adapter=adapter)


def check_command(adapter: str, command: str | list[str]) -> tuple[str, ...]:
    """Refuse ``command`` unless it is a read for ``adapter``; return its command words."""
    if adapter == "m365_cli":
        return check_m365_command(command, adapter=adapter)
    if adapter in {"powershell_graph", "m365dsc"}:
        if not isinstance(command, str):
            raise CommandRefused("a PowerShell command must be a string", adapter=adapter)
        return check_powershell_command(command, adapter=adapter)
    raise CommandRefused(f"unknown adapter {adapter!r}", adapter=str(adapter))


def words_are_read(adapter: str, words: list[str] | tuple[str, ...]) -> bool:
    """Whether logged command words are reads, judged by the same rules the adapters enforce.

    The API ledger calls this on the words an adapter recorded, so a log written by a build that
    did not enforce the allowlist is still classified correctly.
    """
    if not words:
        return False
    lowered = tuple(str(word).lower() for word in words)
    if adapter == "m365_cli":
        return lowered[-1] in M365_READ_VERBS or (len(lowered) >= 3 and lowered[:2] == M365_REPORT_PREFIX)
    if adapter in {"powershell_graph", "m365dsc"}:
        extra = DSC_READ_COMMANDS if adapter == "m365dsc" else frozenset()
        return all(_allowed_word(str(word), extra) for word in words)
    return False


def classify_command(adapter: str, command: str | list[str]) -> CommandClass:
    """Classify a logged command with the same rules the adapters enforce."""
    try:
        words = check_command(adapter, command)
    except CommandRefused as exc:
        return CommandClass(adapter=adapter, read_only=False, words=(), reason=exc.reason)
    return CommandClass(adapter=adapter, read_only=True, words=words)


def refusal_response(command: str, exc: CommandRefused) -> dict[str, str]:
    """Adapter result for a refused command; ``command`` is the already-redacted text."""
    return {
        "error": f"command_refused:{exc.reason}",
        "error_class": REFUSED_ERROR_CLASS,
        "command": command,
        "refusal_reason": exc.reason,
    }


# SharePoint admin REST -----------------------------------------------------------------------------
#
# Pinned from ScubaGear's API catalogue (schemas/ScubaGearApiCatalog.json, entries
# Get-SharePointAdminApiEndpoint and Get-SPOTenantRest): the tenant settings are one GET of
# ``/_api/SPO.Tenant`` on ``https://{domain}-admin.sharepoint.com`` with Accept
# ``application/json;odata=verbose``. ``{domain}`` is the prefix of the tenant's current SharePoint
# host, read from the Graph root site (``siteCollection.hostname``; commercial and GCC).
SHAREPOINT_ADMIN_METHOD = "GET"
SHAREPOINT_ADMIN_READ_PATHS = frozenset({"/_api/SPO.Tenant"})
SHAREPOINT_ADMIN_ACCEPT = "application/json;odata=verbose"
SHAREPOINT_ADMIN_HOST_SUFFIX = "-admin.sharepoint.com"
# Header names the read may carry, compared case-insensitively; nothing else (no method override).
SHAREPOINT_ADMIN_HEADERS = frozenset({"authorization", "accept", "user-agent"})
_SHAREPOINT_PREFIX = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,55}[a-z0-9])?")
_PRINTABLE_URL = re.compile(r"[\x21-\x7e]+")


class RequestRefused(ValueError):
    """An HTTP request that is not one of the pinned SharePoint admin reads; nothing was sent."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def sharepoint_admin_host(prefix: object) -> str | None:
    """``<prefix>-admin.sharepoint.com`` for a plain lower-case tenant prefix, else None."""
    if not isinstance(prefix, str) or not _SHAREPOINT_PREFIX.fullmatch(prefix):
        return None
    return f"{prefix}{SHAREPOINT_ADMIN_HOST_SUFFIX}"


def sharepoint_admin_request_violation(
    method: object, url: object, *, headers: Mapping[str, object] | None = None, body: object = None,
) -> str | None:
    """Why a request to the SharePoint admin host is refused, or None when it is the pinned read.

    The URL must be exactly ``https://<prefix>-admin.sharepoint.com/_api/SPO.Tenant`` in canonical
    form: printable ASCII only (urlsplit would silently drop a tab or line feed), lower-case host, no
    user information, port, trailing dot, parameters, query or fragment, and no percent-encoding.
    """
    if method != SHAREPOINT_ADMIN_METHOD:
        return f"{method!r} is not the pinned GET" if isinstance(method, str) else "the method must be the string GET"
    if body is not None:
        return "a SharePoint admin read must not carry a body"
    if not isinstance(url, str) or not _PRINTABLE_URL.fullmatch(url):
        return "the URL must be printable ASCII without spaces"
    for path in sorted(SHAREPOINT_ADMIN_READ_PATHS):
        if not url.startswith("https://") or not url.endswith(path):
            continue
        host = url[len("https://"):len(url) - len(path)]
        if host.endswith(SHAREPOINT_ADMIN_HOST_SUFFIX) and sharepoint_admin_host(host[: -len(SHAREPOINT_ADMIN_HOST_SUFFIX)]) == host:
            break
    else:
        return "requests may only be GET https://<tenant>-admin.sharepoint.com/_api/SPO.Tenant"
    if headers is not None:
        if not isinstance(headers, Mapping):
            return "headers must be a mapping"
        names = [str(name).strip().lower() for name in headers]
        if len(set(names)) != len(names) or set(names) - SHAREPOINT_ADMIN_HEADERS:
            return "only the Authorization, Accept and User-Agent headers are allowed"
        accept = next((value for name, value in headers.items() if str(name).strip().lower() == "accept"), None)
        if accept is not None and accept != SHAREPOINT_ADMIN_ACCEPT:
            return "the Accept header must be the pinned application/json;odata=verbose"
    return None


def check_sharepoint_admin_request(
    method: object, url: object, *, headers: Mapping[str, object] | None = None, body: object = None,
) -> str:
    """Return ``url`` when the request is the pinned SharePoint admin read; raise RequestRefused otherwise."""
    reason = sharepoint_admin_request_violation(method, url, headers=headers, body=body)
    if reason is not None:
        raise RequestRefused(reason)
    return str(url)
