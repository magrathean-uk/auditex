"""Offline, allow-listed readers for external Microsoft assessment exports.

Formats were checked against Maester 2.3's ConvertTo-MtMaesterResult,
ScubaGear 1.8's consolidated sample/report writer, and Monkey365 1.0's
monkeyoutput OCSF writer. This module never runs those tools or copies raw
provider/authentication payloads into its output.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from uuid import UUID

from azure_tenant_audit.strict_json import key_label
from azure_tenant_audit.text_validity import valid_text

# The schema version also versions the ID encoding. From 2026-12-03 every check, control and resource ID is the
# export's own text (an ID with a lone surrogate is refused), so such IDs join exactly. Earlier files stay readable
# and are never rewritten, but their IDs are not known to be exact: 2026-10-18 writers repaired a lone surrogate to
# <U+D800> (and some wrote a literal "<U+" as "<U+003C>U+"), and 2026-12-02 shared that validator without recording
# the encoding, so an ID spelt like a code point escape in either may be a repair (``ids_are_exact``).
SCHEMA_VERSION = "2026-12-03"
LEGACY_SCHEMA_VERSIONS = ("2026-10-18", "2026-12-02")
# The shipped JSON Schema for each supported version (current output and the legacy files still read).
SCHEMA_FILES = {
    version: f"schemas/external_assessment-{version}.schema.json" for version in (*LEGACY_SCHEMA_VERSIONS, SCHEMA_VERSION)
}
SOURCES = ("maester", "scubagear", "monkey365")
STATUSES = {"pass", "fail", "unknown", "not_applicable", "error"}
SEVERITIES = {"critical", "high", "medium", "low", "info", "unknown"}
_SHA = re.compile(r"^[0-9a-f]{64}$")
# The slash is left out of the inner class, so a pointer splits into segments in one way only and matching is linear.
_POINTER = re.compile(r"^(?:/(?:[^~/]|~[01])*)*$")
# The importer writes at most one control ID per check. A comparison repeats a check under each of its control IDs, so
# an unbounded list would make its output grow with the square of the file.
_MAX_CONTROL_IDS = 16
# A tool version as ScubaGear, Maester and Monkey365 write it: dotted numbers, an optional leading "v" and an
# optional short pre-release or build suffix. Nothing else (no space, colon or newline) can ride in a version.
_VERSION = re.compile(r"^v?[0-9]+(?:\.[0-9]+){0,3}(?:[-+][0-9A-Za-z]+(?:[.-][0-9A-Za-z]+){0,5})?$")
_VERSION_MAX = 40
_SURROGATE = re.compile("[\ud800-\udfff]")


def _object(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    return value


def _optional_object(value: Any, label: str) -> dict:
    return {} if value is None else _object(value, label)


def _text(value: Any, label: str, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty string")
    return value.strip()


def _display(text: str) -> str:
    """Display text (a title): each lone surrogate becomes a visible <U+D800>, the rest is unchanged."""
    return valid_text(text, escape=True)[0]


def _join_id(value: Any, label: str) -> str:
    """A check, control or resource ID exactly as the export wrote it.

    An ID is a join key: two exports agree on a control only when its IDs are equal. A lone surrogate (from a JSON
    ``\\ud800`` escape) cannot be written as valid text, and any repaired spelling of it is text an earlier import (or
    another export) may already hold literally, so a malformed ID is refused rather than repaired: it never joins.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty string")
    if _SURROGATE.search(value):
        raise ValueError(f"a {label} is not valid text (a lone surrogate), so it cannot be kept exactly as a join key")
    return value


def _version(value: Any) -> str | None:
    """The tool version when it has the version grammar, else None: a version never carries other text."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if len(text) <= _VERSION_MAX and _VERSION.fullmatch(text) else None


def _list(value: Any, label: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array")
    return value


def _tenant(value: Any) -> str | None:
    if value is None or value == "":
        return None
    text = _text(value, "tenant ID")
    # Maester explicitly emits this placeholder when no Graph/Teams session exists.
    if text == "TenantId (not connected to Graph)":
        return None
    try:
        result = UUID(text)
    except (ValueError, AttributeError) as exc:
        raise ValueError("tenant ID must be an immutable Microsoft tenant UUID") from exc
    if result.int == 0:
        raise ValueError("tenant ID must not be the empty UUID")
    return str(result)


def _timestamp(value: Any) -> str | None:
    value = _text(value, "assessment timestamp", nullable=True)
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("assessment timestamp must be ISO 8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("assessment timestamp must include a timezone")
    try:
        return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")
    except OverflowError as exc:
        raise ValueError("assessment timestamp is outside the years 1 to 9999 in UTC") from exc


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key_label(key)}")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


_EMPTY_ARRAY_MARKER = "__external_assessment_empty_array_5d1c__"


def _scubagear_json(raw: bytes) -> Any:
    """A ScubaResults file as JSON, allowing the two shapes ScubaGear writes inside its embedded export ``Raw``.

    The Exchange and Security Suite exporters both write ``accepted_domains`` directly in ``Raw``, and PowerShell writes
    an empty array as nothing (``"key": ,``). Neither is read here. A repeated key or an empty value anywhere else,
    ``Results`` and ``MetaData`` included, is refused: it would leave open what the report says.
    """
    from .scubagear_export import _REPAIR, _matches_inside_strings, _Pairs

    def parse(text: str) -> Any:
        return json.loads(text, object_pairs_hook=_Pairs, parse_constant=_invalid_constant)

    text = raw.decode(json.detect_encoding(raw), "surrogatepass")  # as json.loads reads bytes
    repaired = False
    try:
        payload = parse(text)
    except json.JSONDecodeError:
        matches = list(_REPAIR.finditer(text))
        if not matches or _EMPTY_ARRAY_MARKER in text or _matches_inside_strings(text, matches):
            raise
        payload = parse(_REPAIR.sub(lambda match: match[1] + json.dumps(_EMPTY_ARRAY_MARKER), text))
        repaired = True
    stack = [(payload, False, False)]  # value, whether it sits inside Raw, whether it is Raw itself
    while stack:
        node, in_raw, is_raw = stack.pop()
        if isinstance(node, _Pairs):
            for key, value in node.items():
                values = node.duplicates.get(key, [value])
                if len(values) > 1 and not (is_raw and key == "accepted_domains"):
                    raise ValueError(f"duplicate JSON key: {key_label(key)}")
                raw_export = node is payload and key == "Raw" and isinstance(value, dict)
                stack.extend((item, in_raw or raw_export, raw_export) for item in values)
        elif isinstance(node, list):
            stack.extend((item, in_raw, False) for item in node)
        elif repaired and not in_raw and node == _EMPTY_ARRAY_MARKER:
            raise ValueError("input must be a valid JSON assessment")
    return payload


def _status(value: Any, mapping: dict[str, str]) -> str:
    return mapping.get(_text(value, "check status").casefold(), "unknown")


def _severity(value: Any) -> str:
    if value is None:
        return "unknown"
    name = _text(value, "severity").casefold()
    name = {"informational": "info", "information": "info"}.get(name, name)
    return name if name in SEVERITIES else "unknown"


def _pointer(*parts: Any) -> str:
    """The exact JSON pointer into the source export. A key that is not valid text (a lone surrogate) cannot be
    written exactly, and a stored evidence pointer is never rewritten, so such an export is refused."""
    if any(isinstance(part, str) and _SURROGATE.search(part) for part in parts):
        raise ValueError("an object key on an evidence path is not valid text, so its JSON pointer cannot be kept exactly")
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _check(source: str, digest: str, pointer: str, *, check_id: Any, title: Any,
           status: str, severity: Any = None, controls: list[str] | None = None,
           resources: list[str] | None = None) -> dict:
    return {
        "id": _join_id(check_id, "check ID"),
        "title": _display(_text(title, "check title")),
        "status": status,
        "severity": _severity(severity),
        "control_ids": list(dict.fromkeys(_join_id(control, "control ID") for control in controls or [])),
        "resource_ids": list(dict.fromkeys(_join_id(resource, "resource ID") for resource in resources or [])),
        "evidence_refs": [{"source": source, "input_sha256": digest, "json_pointer": pointer}],
    }


class _PlainTitle(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def _scuba_title(value: Any) -> str:
    # Scuba appends an HTML badge div to the requirement in its JSON output.
    title = _text(value, "ScubaGear requirement").split("<div", 1)[0]
    # The markup is stripped from the title as read; a lone surrogate in it is made visible afterwards (``_check``).
    parser = _PlainTitle()
    parser.feed(title)
    return " ".join("".join(parser.parts).split())


def _maester(payload: Any, digest: str) -> tuple[list[dict], list[Any], Any, Any]:
    root = _object(payload, "Maester export")
    if not {"Tests", "TenantId", "CurrentVersion", "ExecutedAt"} <= root.keys():
        raise ValueError("JSON is not a supported Maester results export")
    tests = _list(root.get("Tests"), "Maester Tests")
    context = _optional_object(root.get("MgContext"), "Maester MgContext")
    checks = []
    for index, raw in enumerate(tests):
        row = _object(raw, "Maester test")
        check_id = _join_id(row.get("Id"), "Maester test ID")
        detail = _optional_object(row.get("ResultDetail"), "Maester ResultDetail")
        resources = []
        for related in _list(detail.get("RelatedObjects", []), "Maester RelatedObjects"):
            related = _object(related, "Maester related object")
            if related.get("Id") is not None:
                resources.append(_join_id(related["Id"], "related object ID"))
        checks.append(_check(
            "maester", digest, _pointer("Tests", index), check_id=check_id,
            title=row.get("Title"),
            status=_status(row.get("Result"), {"passed": "pass", "failed": "fail", "error": "error"}),
            severity=row.get("Severity"), resources=resources,
            controls=[check_id] if check_id.lstrip().startswith(("CIS.", "CISA.")) else [],
        ))
    return checks, [root.get("TenantId"), context.get("TenantId")], root.get("CurrentVersion"), root.get("ExecutedAt")


def _scubagear(payload: Any, digest: str) -> tuple[list[dict], list[Any], Any, Any]:
    root = _object(payload, "ScubaGear export")
    metadata = _object(root.get("MetaData"), "ScubaGear MetaData")
    if metadata.get("Tool") != "ScubaGear":
        raise ValueError("JSON is not a ScubaGear consolidated export")
    results = _object(root.get("Results"), "ScubaGear Results")
    checks = []
    for product, groups in results.items():
        for group_index, group in enumerate(_list(groups, "ScubaGear product groups")):
            group = _object(group, "ScubaGear group")
            for index, raw in enumerate(_list(group.get("Controls"), "ScubaGear Controls")):
                row = _object(raw, "ScubaGear control")
                control = _join_id(row.get("Control ID"), "ScubaGear control ID")
                # N/A means manual/not-implemented/third-party in this writer,
                # rather than proof that the control does not apply.
                status = _status(row.get("Result"), {
                    "pass": "pass", "fail": "fail", "warning": "fail", "error": "error",
                    "not applicable": "not_applicable",
                })
                checks.append(_check(
                    "scubagear", digest, _pointer("Results", product, group_index, "Controls", index),
                    check_id=control, title=_scuba_title(row.get("Requirement")), status=status,
                    controls=[control],
                ))
    return checks, [metadata.get("TenantId")], metadata.get("ToolVersion"), metadata.get("TimestampZulu")


def _monkey365(payload: Any, digest: str) -> tuple[list[dict], list[Any], Any, Any]:
    # PowerShell's pipeline JSON export unwraps a single result object.
    rows = payload if isinstance(payload, list) else [_object(payload, "Monkey365 export")]
    checks, tenant_ids, versions, timestamps = [], [], set(), []
    for index, raw in enumerate(rows):
        row = _object(raw, "Monkey365 finding")
        finding = _object(row.get("findingInfo"), "Monkey365 findingInfo")
        metadata = _object(row.get("metadata"), "Monkey365 metadata")
        product = _object(metadata.get("product"), "Monkey365 product")
        if product.get("name") != "Monkey365":
            raise ValueError("JSON is not a Monkey365 export")
        cloud = _object(row.get("cloud"), "Monkey365 cloud")
        organization = _object(cloud.get("organization"), "Monkey365 organization")
        tenant_ids.append(organization.get("id"))
        # Azure cloud.account.id is a subscription ID, not the tenant ID.
        if str(cloud.get("provider", "")).casefold() in {"microsoft365", "entraid"}:
            tenant_ids.append(_optional_object(cloud.get("account"), "Monkey365 account").get("id"))
        version = _version(_text(product.get("version"), "Monkey365 version", nullable=True))
        if version is not None:
            versions.add(version)
        timestamp = _timestamp(row.get("time"))
        if timestamp:
            timestamps.append(timestamp)
        resource = _optional_object(row.get("resources"), "Monkey365 resources")
        resources = [_join_id(resource["id"], "Monkey365 resource ID")] if resource.get("id") else []
        checks.append(_check(
            "monkey365", digest, _pointer(index) if isinstance(payload, list) else "",
            check_id=finding.get("id"), title=finding.get("title"), severity=row.get("severity"),
            status=_status(row.get("statusCode"), {"pass": "pass", "fail": "fail", "error": "error"}),
            resources=resources,
        ))
    if len(versions) > 1:
        raise ValueError("Monkey365 export contains conflicting tool versions")
    # No benchmark version/controls are present in the OCSF JSON writer. Do not
    # infer them from titles, severity, plugin IDs or the separate ruleset files.
    latest = max(timestamps, key=lambda stamp: datetime.fromisoformat(stamp.replace("Z", "+00:00")), default=None)
    return checks, tenant_ids, next(iter(versions), None), latest


def validate_assessment(payload: Any, *, strict: bool = False) -> dict:
    """Validate the strict canonical envelope; return it unchanged or raise ValueError.

    ``source_version`` is a nonempty string or null in a file written before the version grammar (legacy files stay
    readable); ``strict`` (every new import) also requires the grammar. Readers that show it pass it through
    ``source_version`` so text in a legacy file never reaches a summary.
    """
    root = _object(payload, "external assessment")
    expected = {"schema_version", "source", "source_version", "tenant_id", "assessed_at", "provenance", "checks"}
    if set(root) != expected or root.get("schema_version") not in (*LEGACY_SCHEMA_VERSIONS, SCHEMA_VERSION):
        raise ValueError("unsupported or malformed external assessment envelope")
    if not isinstance(root.get("source"), str) or root["source"] not in SOURCES:
        raise ValueError("unsupported assessment source")
    if strict and root["source_version"] is not None and _version(root["source_version"]) != root["source_version"]:
        raise ValueError("source_version must be a tool version number or null")
    _text(root["source_version"], "source_version", nullable=True)
    if _tenant(root["tenant_id"]) != root["tenant_id"]:
        raise ValueError("canonical tenant ID must be a normalized UUID or null")
    _timestamp(root["assessed_at"])
    provenance = _object(root["provenance"], "provenance")
    if set(provenance) != {"input_sha256", "input_name", "identity_source"}:
        raise ValueError("malformed assessment provenance")
    digest = provenance["input_sha256"]
    if not isinstance(digest, str) or not _SHA.fullmatch(digest):
        raise ValueError("invalid input SHA-256")
    name = _text(provenance["input_name"], "input_name")
    if name != Path(name).name or "/" in name or "\\" in name or name in {".", ".."}:
        raise ValueError("input_name must be a filename")
    identity = provenance["identity_source"]
    if not isinstance(identity, str) or identity not in {"source", "operator", "unverified"}:
        raise ValueError("invalid identity_source")
    if (root["tenant_id"] is None) != (identity == "unverified"):
        raise ValueError("tenant identity and provenance disagree")
    fields = {"id", "title", "status", "severity", "control_ids", "resource_ids", "evidence_refs"}
    for check in _list(root["checks"], "checks"):
        check = _object(check, "check")
        if set(check) != fields:
            raise ValueError("malformed canonical check")
        _text(check["id"], "check ID")
        _text(check["title"], "check title")
        if (not isinstance(check["status"], str) or check["status"] not in STATUSES
                or not isinstance(check["severity"], str) or check["severity"] not in SEVERITIES):
            raise ValueError("invalid canonical check status or severity")
        if len(_list(check["control_ids"], "control_ids")) > _MAX_CONTROL_IDS:
            raise ValueError(f"a check must not hold more than {_MAX_CONTROL_IDS} control_ids")
        for key in ("control_ids", "resource_ids"):
            for value in _list(check[key], key):
                _text(value, key)
        refs = _list(check["evidence_refs"], "evidence_refs")
        if not refs:
            raise ValueError("every check requires an evidence reference")
        for ref in refs:
            ref = _object(ref, "evidence reference")
            if set(ref) != {"source", "input_sha256", "json_pointer"}:
                raise ValueError("malformed evidence reference")
            if ref["source"] != root["source"] or ref["input_sha256"] != digest:
                raise ValueError("evidence source hash does not match provenance")
            if not isinstance(ref["json_pointer"], str) or not _POINTER.fullmatch(ref["json_pointer"]):
                raise ValueError("invalid JSON pointer")
    return root


def import_assessment(source: str, input_path: str | Path, tenant_id: str | None = None) -> dict:
    """Read one external JSON export without contacting or changing a tenant."""
    source = source.casefold()
    if source not in SOURCES:
        raise ValueError(f"unsupported assessment source: {source}")
    path = Path(input_path)
    from azure_tenant_audit.guarded_io import read_guarded_bytes
    from azure_tenant_audit.resources import (
        is_shipped_resource,
        path_exists,
        resolve_resource_path,
    )

    if not path_exists(path) and is_shipped_resource(path):
        # A shipped example named by its repository path, as --sample takes it; a file at the given path comes first.
        path = resolve_resource_path(path)
    raw = read_guarded_bytes(path, field="input", max_bytes=64 * 1024 * 1024)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("external assessment exceeds 64 MiB")
    invalid = False
    try:
        # json.loads recognizes PowerShell UTF-8/UTF-16 BOMs as well as UTF-8. A JSON \ud800 escape decodes to a lone
        # surrogate: the parsers read the payload as written, a malformed ID is refused (``_join_id``), titles are
        # made visible (``_display``) and a pointer that would need one is refused (``_pointer``).
        payload = (_scubagear_json(raw) if source == "scubagear" else
                   json.loads(raw, object_pairs_hook=_pairs, parse_constant=_invalid_constant))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        invalid = True
    if invalid:
        raise ValueError("input must be a valid JSON assessment") from None
    digest = hashlib.sha256(raw).hexdigest()
    parser = {"maester": _maester, "scubagear": _scubagear, "monkey365": _monkey365}[source]
    checks, identities, version, timestamp = parser(payload, digest)
    explicit_ids = {_tenant(value) for value in identities} - {None}
    supplied = _tenant(tenant_id)
    if len(explicit_ids) > 1 or (explicit_ids and supplied and supplied not in explicit_ids):
        raise ValueError("conflicting tenant IDs in source or operator binding")
    identified = next(iter(explicit_ids), supplied)
    canonical = {
        "schema_version": SCHEMA_VERSION, "source": source,
        "source_version": _version(version),
        "tenant_id": identified, "assessed_at": _timestamp(timestamp),
        "provenance": {
            "input_sha256": digest, "input_name": path.name,
            "identity_source": "source" if explicit_ids else "operator" if supplied else "unverified",
        },
        "checks": checks,
    }
    if valid_text(canonical)[1]:
        raise ValueError("external assessment holds text that is not valid Unicode outside its IDs and titles")
    return validate_assessment(canonical, strict=True)


def ids_are_exact(schema_version: Any) -> bool:
    """True when a canonical file of ``schema_version`` holds every ID exactly as its export wrote it."""
    return schema_version == SCHEMA_VERSION


def source_version(value: Any) -> str | None:
    """The tool version to show: a legacy file's ``source_version`` outside the version grammar shows as null."""
    return _version(value)
