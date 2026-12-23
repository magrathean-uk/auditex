"""Text, table and JSON helpers that every report renderer and the customer pack share."""
from __future__ import annotations

import hashlib
import html
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.citations import dedupe_citations
from azure_tenant_audit.guarded_io import guard_session, open_pinned_binary
from azure_tenant_audit.output_redaction import (
    PUBLIC_ADDRESSES,
    run_path_roots,
    scrub_run_paths,
)
from azure_tenant_audit.run_files import UnsafeRunFileError, read_run_file

from . import report_tokens

# Legal review C1: the fixed scope line every report, customer pack README, handoff and explorer page carries.
REPORT_DISCLAIMER = (
    "This report is evidence from an automated, read-only audit run on the date shown. It is not a certificate, an "
    "assurance opinion or legal advice, and it covers only what the run could read. Coverage gaps are listed and are "
    "part of the result."
)
# Severity ordering used for deterministic CSV row sort (highest first).
# Anything outside this set sorts after ``info`` to keep the order stable.
_SEVERITY_RANK: Mapping[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
}


def _read_json(path: Path | None, fallback: Any, *, root: Path | None = None) -> Any:
    if path is None:
        return fallback
    base = root if root is not None else path.parent
    try:
        relative = path.relative_to(base)
    except ValueError:
        relative = None
    if relative is None:
        raise UnsafeRunFileError("run-file", reason="outside") from None
    try:
        data = read_run_file(base, relative)
    except UnsafeRunFileError:
        raise
    except (FileNotFoundError, OSError):
        return fallback
    invalid = False
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        invalid = True
    if invalid:
        raise UnsafeRunFileError("run-file") from None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError):
        return fallback


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _text(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value)


# What a report says for a value the run never recorded.
DATA_NOT_RECORDED = "not recorded in this bundle"


def _provider_platform(summary: Mapping[str, Any], manifest: Mapping[str, Any]) -> str:
    platform = _text(manifest.get("platform") or summary.get("platform") or "m365").strip()
    return platform or "m365"


def _provider_label(platform: str) -> str:
    labels = {
        "m365": "Microsoft 365",
        "microsoft_365": "Microsoft 365",
        "entra": "Microsoft 365",
        "google_workspace": "Google Workspace",
    }
    return labels.get(platform, platform.replace("_", " ").title())


def _citation(
    artifact_path: str,
    *,
    reason: str,
    record_key: str | None = None,
    json_pointer: str | None = None,
) -> dict[str, Any]:
    payload = {"artifact_path": artifact_path, "reason": reason}
    if record_key:
        payload["record_key"] = record_key
    if json_pointer:
        payload["json_pointer"] = json_pointer
    return payload


def _dedupe_citations(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return dedupe_citations(rows)


def _finite(value: Any) -> Any:
    """``value`` with every NaN or infinite float as ``None``: such a number read from a tampered bundle is unknown, and
    JSON, SARIF and OSCAL output stays strict JSON (M18-T03d)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(item) for item in value]
    return value


def _json(value: Any) -> str:
    return json.dumps(_finite(value), indent=2, sort_keys=True, ensure_ascii=False, default=str, allow_nan=False)


def _relative_source(path: Path, run_path: Path) -> str:
    try:
        return str(path.relative_to(run_path))
    except ValueError:
        return str(path)


def _sha256_file(path: Path, *, root: Path | None = None) -> str | None:
    base = root if root is not None else path.parent
    try:
        relative = path.relative_to(base)
    except ValueError:
        relative = None
    if relative is None or ".." in relative.parts:
        raise UnsafeRunFileError("run-file", reason="outside") from None
    try:
        digest = hashlib.sha256()
        with guard_session() as context, open_pinned_binary(path, field="run-file", context=context) as stream:
            while block := stream.read(1024 * 1024):
                digest.update(block)
        return digest.hexdigest()
    except UnsafeRunFileError:
        raise
    except OSError:
        return None


def _integrity_summary(result: Mapping[str, Any]) -> dict[str, Any]:
    """The hash check as the handoff and the customer pack carry it."""
    status = str(result.get("status") or "absent")
    modified = [str(row.get("path")) for row in result.get("modified") or [] if isinstance(row, Mapping)]
    missing = [str(item) for item in result.get("missing") or []]
    symlinks = [str(item) for item in result.get("symlinks") or []]
    unexpected = [str(item) for item in result.get("unexpected") or []]
    if status == "verified":
        text = f"{result.get('checked_count')} artifact(s) match the hashes recorded when the run was finalized."
    elif status == "mismatch":
        sentences = []
        if result.get("modified_count") or result.get("missing_count") or not (symlinks or unexpected):
            sentences.append(
                f"{result.get('modified_count')} artifact(s) changed and {result.get('missing_count')} are missing "
                "since the run was finalized."
            )
        if result.get("symlink_count"):
            sentences.append(f"{result.get('symlink_count')} symbolic link(s) sit in the run; links are never followed or trusted.")
        if result.get("unexpected_count"):
            sentences.append(
                f"{result.get('unexpected_count')} file(s) that the hash manifest does not list sit at paths the product reads."
            )
        text = " ".join(sentences)
    elif status == "invalid":
        text = str(result.get("message") or "The bundle hash manifest cannot be read.")
    else:
        text = "No bundle hash manifest: this run was finalized before one was written, so its artifacts cannot be checked."
    return {
        "status": status,
        "summary": text,
        "path": result.get("path"),
        "algorithm": result.get("algorithm"),
        "checked_count": result.get("checked_count"),
        "modified_count": result.get("modified_count"),
        "missing_count": result.get("missing_count"),
        "unlisted_count": result.get("unlisted_count"),
        "symlink_count": result.get("symlink_count"),
        "unexpected_count": result.get("unexpected_count"),
        "manifest_missing": bool(result.get("manifest_missing")),
        "modified_paths": modified,
        "missing_paths": missing,
        "unlisted_paths": [str(item) for item in result.get("unlisted") or []],
        "symlink_paths": symlinks,
        "unexpected_paths": unexpected,
        "manifest_sha256": result.get("manifest_sha256"),
    }


def _status_counts_text(statuses: Any) -> str:
    if not isinstance(statuses, Mapping) or not statuses:
        return ""
    return ", ".join(f"{key}: {statuses[key]}" for key in sorted(statuses, key=str))


def _is_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0
def _run_path_roots(run_path: Path) -> list[str]:
    """Every spelling of the run directory a payload may carry, longest first."""
    return list(run_path_roots(run_path))


def _scrub_run_path(text: str, roots: list[str]) -> str:
    """Remove the operator's local run path from text: paths below the run become run-relative, the run ``<run-dir>``."""
    return scrub_run_paths(text, roots)


def _pack_safe(value: Any, run_path: Path, *, roots: list[str] | None = None) -> Any:
    """A copy of ``value`` with no absolute path of the operator's machine in it (the pack goes to a customer)."""
    roots = roots if roots is not None else _run_path_roots(run_path)
    if isinstance(value, str):
        return _scrub_run_path(value, roots)
    if isinstance(value, Mapping):
        return {key: _pack_safe(item, run_path, roots=roots) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_pack_safe(item, run_path, roots=roots) for item in value]
    return value


def display_text(value: Any) -> str:
    """Make invisible and directional controls visible in human-readable output.

    A control becomes ``<U+XXXX>``; text that already reads ``<U+`` has its ``<`` written as ``<U+003C>`` first, so a
    label holding the literal marker never renders the same as one holding the control. Other text, including
    ordinary non-ASCII letters, is unchanged.
    """
    def visible(char: str) -> str:
        codepoint = ord(char)
        if (unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"}
                or codepoint in {0x115F, 0x3164}
                or 0xFE00 <= codepoint <= 0xFE0F or 0xE0100 <= codepoint <= 0xE01EF):
            return f"<U+{codepoint:04X}>"
        return char
    return "".join(visible(char) for char in _text(value, "").replace("<U+", "<U+003C>U+"))


def _display_data(value: Any) -> Any:
    """Escape strings, keys included, before serialising structured values for a report."""
    if isinstance(value, str):
        return display_text(value)
    if isinstance(value, dict):
        return {display_text(key) if isinstance(key, str) else key: _display_data(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_display_data(item) for item in value]
    return value


# A backslash that would escape the next punctuation character (it could cancel the pipe escape), link brackets and
# the table cell separator.
_MARKDOWN_INLINE_SPECIAL = re.compile(r"\\(?=[!-/:-@\[-`{-~])|[\[\]|]")


def markdown_inline(value: Any) -> str:
    """Untrusted text as one line of Markdown that renders literally (R064, R134).

    Controls and line separators become visible escapes, ``<`` becomes an entity (no raw HTML or autolink can open; a lone ``>`` cannot start
    either, so ``a -> b`` stays readable), link brackets and the table cell separator are backslash-escaped.
    Identifiers (``MS.AAD.1.1v1``, ``identity:global_admin``) stay readable.
    Shared by the report, customer-pack and compare Markdown renderers.
    """
    return _markdown_literal(display_text(value))


def _markdown_literal(text: str) -> str:
    """Markdown escaping only, for text ``display_text`` has already made visible (escaping it twice would double
    the ``<U+003C>`` of a literal marker). An ``&`` that starts an entity is escaped so the text shows as typed; a bare
    ``&`` already renders literally and stays readable."""
    escaped = _MARKDOWN_ENTITY_START.sub("&amp;", _MARKDOWN_INLINE_SPECIAL.sub(lambda match: "\\" + match[0], text.strip()))
    return escaped.replace("<", "&lt;")


_MARKDOWN_ENTITY_START = re.compile(r"&(?=#?[A-Za-z0-9]+;)")


def _markdown_cell(value: Any) -> str:
    return markdown_inline(_text(value, ""))


def _markdown_code(value: Any) -> str:
    """Text as a code span outside a table. Entities and backslashes stay literal in a code span, so only controls are
    made visible, and the fence is one backtick longer than any run of them in the text."""
    text = display_text(value).strip()
    if not text:
        return ""
    fence = "`" * (max((len(run) for run in re.findall("`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _markdown_scalar(value: Any) -> str:
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "true" if value else "false"
    return _markdown_cell(value)


def _markdown_inline_group(value: Any) -> str:
    """One readable group: a record as ``key: value`` pairs, a list in order, a scalar as itself."""
    if isinstance(value, dict):
        return "; ".join(f"{_markdown_cell(key)}: {_markdown_inline_group(item)}" for key, item in sorted(value.items(), key=lambda pair: str(pair[0])))
    if isinstance(value, list):
        return ", ".join(_markdown_inline_group(item) for item in value)
    return _markdown_scalar(value)


def _markdown_value(value: Any) -> str:
    """A table cell. A nested value is split into readable groups (a record per line, a record's fields as
    ``key: value``) instead of one long JSON string; the underlying JSON and CSV are unchanged."""
    if isinstance(value, (dict, list)):
        if not value:
            return _markdown_literal(json.dumps(value))
        shown = value  # each piece is made visible once, by _markdown_cell
        if isinstance(shown, dict):
            groups = [f"{_markdown_cell(key)}: {_markdown_inline_group(item)}" for key, item in sorted(shown.items(), key=lambda pair: str(pair[0]))]
        elif all(isinstance(item, (dict, list)) for item in shown):
            groups = [_markdown_inline_group(item) for item in shown]
        else:
            groups = [_markdown_inline_group(shown)]
        return "<br>".join(groups)
    return _markdown_cell(value)


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+.!|~\-])")
_PUBLIC_ADDRESS_TEXT = re.compile(
    r"(?<![A-Za-z0-9._%+\-])(" + "|".join(re.escape(item) for item in sorted(PUBLIC_ADDRESSES)) + r")(?![A-Za-z0-9\-]|\.[A-Za-z0-9])",
    re.IGNORECASE)


def _markdown_plain(value: Any) -> str:
    """Escape HTML and Markdown control characters in untrusted explainer text."""
    escaped = html.escape(_text(value).replace("\n", " ").replace("\r", " "), quote=False)
    parts = _PUBLIC_ADDRESS_TEXT.split(escaped)
    # Odd items are exact public addresses (kept verbatim so the final redaction pass still recognises
    # them); everything around them is escaped.
    return "".join(part if index % 2 else _MARKDOWN_SPECIAL.sub(r"\\\1", part)
                   for index, part in enumerate(parts))

# One vocabulary for data a human report cannot show as a number: a value the run never recorded, a section the
# reader left out of this report, and a measured zero are three different things and never read alike.
DATA_NOT_INCLUDED = "not included in this report"


# The shared magra-v1 tokens and the report rules that name them, inlined: the page fetches nothing.
_HTML_STYLE = f"<style>\n{report_tokens.report_stylesheet()}</style>"


def _html(value: Any) -> str:
    return html.escape(display_text(value), quote=True)


def _html_lines(value: str) -> str:
    return "\n".join(_html(line) for line in value.split("\n"))


def _plural_word(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"
